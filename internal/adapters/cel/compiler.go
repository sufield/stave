package cel

import (
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"

	"github.com/google/cel-go/cel"
	exprpb "google.golang.org/genproto/googleapis/api/expr/v1alpha1"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/predicate"
)

// CELExpression is a compiled CEL source string. Typed alias so the
// compile/cache layer carries the meaning end-to-end and so the
// expression string never accidentally mixes with arbitrary user
// strings (predicate keys, parameter values, etc.).
type CELExpression string

// String returns the raw expression source.
func (e CELExpression) String() string { return string(e) }

// CompiledPredicate holds a compiled CEL program and its source expression.
// The cel.Program is wrapped behind Evaluate / IsValid so the vendor
// type does not leak across the package boundary; consumers read
// Expression directly because it is just a string.
type CompiledPredicate struct {
	program    cel.Program
	Expression CELExpression
}

// scopeVar values for predicateToExpr / ruleToExpr. The empty string
// is the top-level (no scope rebinding); ScopeVarItem is the bound
// name inside any_match / all_match clauses.
const (
	scopeVarTopLevel = ""
	ScopeVarItem     = "__id"
)

// IsValid reports whether the predicate has a non-nil compiled program.
// Use to guard call sites that consume CompiledPredicate values built
// from heterogeneous sources (caches, decoders) where a zero-value
// struct could otherwise reach Eval and panic.
func (cp CompiledPredicate) IsValid() bool {
	return cp.program != nil
}

// Compiler translates UnsafePredicate structures into compiled CEL programs.
// Compiled programs are cached by expression string for thread-safe reuse.
//
// Persistence layer (optional, opt-in via cacheDir != ""):
// the disk cache holds CheckedExpr protos keyed by SHA-256 of the
// expression string. On Compile(), a cache hit skips parse +
// type-check and only re-runs env.Program (the cheaper planning
// step). Every cached entry's SHA is recomputed from the live
// expression before the AST is trusted — see persist.go for the
// poisoning-defense contract. Persistence is short-circuited by the
// STAVE_DISABLE_CEL_CACHE env var so an operator can roll back the
// optimisation without redeploying.
type Compiler struct {
	env   *cel.Env
	mu    sync.RWMutex
	cache map[string]CompiledPredicate

	// cacheDir is the directory holding cache.pb. Empty disables
	// the disk layer entirely.
	cacheDir string

	// diskCache is the live-process projection of what was loaded
	// from disk. Population happens once in NewCompiler when a
	// cacheDir is set; lookups thereafter are read-only against
	// this map. Distinct from `cache` (the post-Program in-memory
	// store) so a disk hit still has to pass through env.Program.
	diskCache map[string]*exprpb.CheckedExpr

	// dirty tracks expressions compiled in this process that did
	// not come from the disk cache. PersistCache emits the union
	// of (diskCache ∪ dirty) so a long-running process gradually
	// extends the cache file as new controls appear.
	dirtyMu sync.Mutex
	dirty   map[string]*exprpb.CheckedExpr
}

// CompilerOption configures a Compiler at construction.
type CompilerOption func(*compilerConfig)

type compilerConfig struct {
	cacheDir string
}

// WithCacheDir directs the Compiler to read and write the on-disk
// CEL compile cache under the given directory. The empty string
// disables the disk layer (the default — preserves the behaviour
// callers had before the cache landed). When the env var
// STAVE_DISABLE_CEL_CACHE is set, this option is honoured at
// construction time but every load/persist short-circuits.
func WithCacheDir(dir string) CompilerOption {
	return func(c *compilerConfig) { c.cacheDir = dir }
}

// NewCompiler creates a Compiler with a pre-configured CEL environment.
// Defaults to in-memory caching only; pass WithCacheDir to enable
// the on-disk cache.
func NewCompiler(opts ...CompilerOption) (*Compiler, error) {
	cfg := compilerConfig{}
	for _, o := range opts {
		o(&cfg)
	}
	env, err := NewEnv()
	if err != nil {
		return nil, fmt.Errorf("create CEL environment: %w", err)
	}
	c := &Compiler{
		env:       env,
		cache:     make(map[string]CompiledPredicate),
		cacheDir:  cfg.cacheDir,
		diskCache: make(map[string]*exprpb.CheckedExpr),
		dirty:     make(map[string]*exprpb.CheckedExpr),
	}
	if cfg.cacheDir != "" && !IsCacheDisabled() {
		c.loadDiskCache()
	}
	return c, nil
}

// loadDiskCache reads the on-disk file into c.diskCache. Logs a
// warning and returns silently on any failure — a missing or
// corrupt cache must never block compilation.
func (c *Compiler) loadDiskCache() {
	entries, err := loadCacheFile(cacheFilePath(c.cacheDir))
	if err != nil {
		slog.Warn("cel: cache load failed; starting cold", "err", err)
		return
	}
	for _, e := range entries {
		// Per-entry poisoning defense (foundational): the stored
		// SHA must match the live SHA of the stored expression.
		// Mismatch means the file was edited or corrupted — drop
		// that entry, keep the rest.
		if hashExpression(e.Expression) != e.ExpressionSHA {
			slog.Warn("cel: cache entry SHA mismatch; dropping",
				"sha", hashExpressionHex(e.Expression))
			continue
		}
		c.diskCache[e.Expression] = e.CheckedExpr
	}
}

// PersistCache writes the union of (diskCache ∪ dirty) to disk.
// Safe to call multiple times; the rename-based persist makes
// concurrent calls last-write-wins with no torn files.
//
// Returns nil and writes nothing when the compiler was built
// without a cacheDir or when STAVE_DISABLE_CEL_CACHE is set.
func (c *Compiler) PersistCache() error {
	if c.cacheDir == "" || IsCacheDisabled() {
		return nil
	}
	c.dirtyMu.Lock()
	total := len(c.diskCache) + len(c.dirty)
	if total == 0 {
		c.dirtyMu.Unlock()
		return nil
	}
	entries := make([]cachedEntry, 0, total)
	for expr, ce := range c.diskCache {
		entries = append(entries, cachedEntry{
			ExpressionSHA: hashExpression(expr),
			Expression:    expr,
			CheckedExpr:   ce,
		})
	}
	for expr, ce := range c.dirty {
		if _, already := c.diskCache[expr]; already {
			continue
		}
		entries = append(entries, cachedEntry{
			ExpressionSHA: hashExpression(expr),
			Expression:    expr,
			CheckedExpr:   ce,
		})
	}
	c.dirtyMu.Unlock()
	return persistCacheFile(cacheFilePath(c.cacheDir), entries)
}

// Compile translates an UnsafePredicate into a compiled CEL program.
// Results are cached by the generated expression string.
func (c *Compiler) Compile(pred policy.UnsafePredicate) (CompiledPredicate, error) {
	expr, err := predicateToExpr(pred, scopeVarTopLevel, 0)
	if err != nil {
		return CompiledPredicate{}, fmt.Errorf("predicate to expression: %w", err)
	}

	// Fast path: read-locked cache lookup.
	c.mu.RLock()
	cached, ok := c.cache[expr]
	c.mu.RUnlock()
	if ok {
		return cached, nil
	}

	// Disk-cache hit path: if we have a CheckedExpr on disk for
	// this exact expression string, skip parse + type-check and
	// rebuild only the cel.Program (the cheaper planning step).
	// The diskCache is populated once at NewCompiler time and is
	// read-only thereafter — no lock needed for the lookup.
	var ast *cel.Ast
	if ce, hit := c.diskCache[expr]; hit {
		ast = checkedExprToAst(ce)
	} else {
		// Cold path: full parse + type-check + plan. env.Compile
		// is safe to call concurrently; holding the write lock
		// during compilation would serialize all compiles across
		// goroutines.
		//
		// Thread-safety contract for the cached value: cel.Program
		// (per the cel-go contract documented at
		// https://pkg.go.dev/github.com/google/cel-go/cel#Program)
		// is safe to call Eval on from multiple goroutines after
		// Program() has returned. This compiler caches the
		// *cel.Program directly, so concurrent readers of `cached`
		// can call Eval without further synchronisation. The cache
		// map itself is the only mutable state and is guarded by
		// c.mu.
		var issues *cel.Issues
		ast, issues = c.env.Compile(expr)
		if issues != nil && issues.Err() != nil {
			return CompiledPredicate{}, fmt.Errorf("compile CEL expression: %w\n  expression: %s", issues.Err(), expr)
		}
		// Stash for the next persist. Best-effort: if the conversion
		// fails we still serve the predicate from memory; we just
		// won't have a cache entry for it on the next cold start.
		if c.cacheDir != "" {
			if ce, convErr := astToCheckedExpr(ast); convErr == nil {
				c.dirtyMu.Lock()
				c.dirty[expr] = ce
				c.dirtyMu.Unlock()
			}
		}
	}

	prg, err := c.env.Program(ast)
	if err != nil {
		return CompiledPredicate{}, fmt.Errorf("program CEL expression: %w", err)
	}

	result := CompiledPredicate{program: prg, Expression: CELExpression(expr)}

	// Double-checked write: another goroutine may have populated the
	// cache while we were compiling. Prefer the existing entry to keep
	// program identity stable for any callers that compared earlier.
	// The duplicate-compile cost on the losing goroutine is bounded by
	// expression count and accepted as cheaper than serialising every
	// compile under the write lock.
	c.mu.Lock()
	if existing, exists := c.cache[expr]; exists {
		c.mu.Unlock()
		return existing, nil
	}
	c.cache[expr] = result
	c.mu.Unlock()

	return result, nil
}

// PredicateToExpr converts an UnsafePredicate to a CEL expression string.
// Exported for diagnostic use; callers should use Compile instead.
func PredicateToExpr(pred policy.UnsafePredicate) (string, error) {
	return predicateToExpr(pred, "", 0)
}

// maxPredicateDepth caps recursion depth between predicateToExpr and
// ruleToExpr. A pathological YAML (or a future bug that re-enters via
// rule.Any/rule.All cycles) would otherwise blow the stack at compile
// time and surface as a process crash rather than a control-load error.
//
// The effective cap is roughly maxPredicateDepth/2 logical nesting
// levels (~100): predicateToExpr → ruleToExpr → predicateToExpr forms
// a two-step recursion where each side increments depth+1, so one
// user-visible nest costs two depth steps. 200 keeps the safety net at
// the same ~100 logical-level guarantee as before while making the
// constant honest about the raw recursion-counter ceiling.
const maxPredicateDepth = 200

// predicateToExpr converts an UnsafePredicate to a CEL expression string.
// scopeVar controls field resolution:
//   - "" (empty): top-level — fields like "properties.x" resolve normally
//   - "__id": inside any_match — bare fields like "type" resolve to __id["type"]
//
// depth is the current recursion depth (0 at top level). Callers
// outside this file should use PredicateToExpr.
func predicateToExpr(pred policy.UnsafePredicate, scopeVar string, depth int) (string, error) {
	if depth > maxPredicateDepth {
		return "", fmt.Errorf("predicate nesting exceeds maximum depth (%d) — possible cycle in control YAML", maxPredicateDepth)
	}
	var parts []string

	if len(pred.Any) > 0 {
		if expr, err := compileRuleGroup(pred.Any, "any", " || ", scopeVar, depth+1); err != nil {
			return "", err
		} else if expr != "" {
			parts = append(parts, expr)
		}
	}

	if len(pred.All) > 0 {
		if expr, err := compileRuleGroup(pred.All, "all", " && ", scopeVar, depth+1); err != nil {
			return "", err
		} else if expr != "" {
			parts = append(parts, expr)
		}
	}

	if len(parts) == 0 {
		// An empty predicate (no any[], no all[], or every nested rule
		// reduced to "") would compile to the literal "false" — every
		// asset evaluates as "safe" silently. That's the worst possible
		// failure mode for a security control: the YAML loaded, the
		// CEL compiled, and nothing ever violates regardless of state.
		// Surface the malformed predicate so the loader can reject the
		// control instead of evaluating against a no-op gate.
		return "", errors.New("empty predicate: at least one any/all rule must produce a non-empty expression")
	}
	return strings.Join(parts, " && "), nil
}

func compileRuleGroup(rules []policy.PredicateRule, label, joiner, scopeVar string, depth int) (string, error) {
	exprs := make([]string, 0, len(rules))
	for i := range rules {
		e, err := ruleToExpr(&rules[i], scopeVar, depth)
		if err != nil {
			return "", fmt.Errorf("%s[%d]: %w", label, i, err)
		}
		if e != "" {
			exprs = append(exprs, e)
		}
	}
	if len(exprs) == 0 {
		return "", nil
	}
	return "(" + strings.Join(exprs, joiner) + ")", nil
}

// resolveValueExprFn returns the CEL expression for a rule's right-hand
// side. ValueFromParam wins over the inline value: when a rule sets
// `value_from_param: foo`, the rule reads `params.foo` at evaluation
// time; otherwise the value is encoded as a literal.
func resolveValueExprFn(r *policy.PredicateRule, v any) (string, error) {
	if r.ValueFromParam != "" {
		name := string(r.ValueFromParam)
		if !isSafeParamName(name) {
			return "", fmt.Errorf("value_from_param %q contains characters outside [A-Za-z0-9_.] — would break out of params accessor", name)
		}
		return "params." + name, nil
	}
	return literal(v)
}

// paramNameRe matches the safe character set for value_from_param /
// cross-field-ref names: ASCII letters, digits, underscore, dot. Any
// other character could break out of the `params.<name>` accessor —
// a parenthesis injects a function call, brackets index a different
// scope, whitespace splits the token. Validating once at compile
// time means the runtime evaluator never sees an attacker-controlled
// CEL fragment from a control YAML.
var paramNameRe = regexp.MustCompile(`^[A-Za-z0-9_.]+$`)

func isSafeParamName(s string) bool {
	return s != "" && paramNameRe.MatchString(s)
}

// ruleToExpr converts a single PredicateRule to a CEL expression.
// scopeVar is passed through for field resolution and recursive calls.
func ruleToExpr(r *policy.PredicateRule, scopeVar string, depth int) (string, error) {
	// Compile nested logic blocks (recursive any/all) if present
	var nestedExpr string
	var err error
	hasNested := len(r.Any) > 0 || len(r.All) > 0
	if hasNested {
		nested := policy.UnsafePredicate{Any: r.Any, All: r.All}
		nestedExpr, err = predicateToExpr(nested, scopeVar, depth+1)
		if err != nil {
			return "", err
		}
	}

	field := r.Field.String()
	op := r.Op

	// If there's no field condition (i.e. empty field and op), and we have nested expressions:
	if field == "" && op == "" && hasNested {
		return nestedExpr, nil
	}

	// Otherwise, compile the field condition
	fieldExpr, err := ruleFieldConditionToExpr(r, scopeVar, depth)
	if err != nil {
		return "", err
	}

	if hasNested && nestedExpr != "" {
		return fmt.Sprintf("(%s && %s)", fieldExpr, nestedExpr), nil
	}

	return fieldExpr, nil
}

// ruleFieldConditionToExpr compiles only the field condition portion of a PredicateRule.
func ruleFieldConditionToExpr(r *policy.PredicateRule, scopeVar string, depth int) (string, error) {
	field := r.Field.String()
	op := r.Op
	val := r.Value.Raw()
	// Empty field name is only valid for the any_identity_match
	// shorthand, which iterates the implicit `identities` list. Every
	// other operator needs a field to resolve against; the earlier
	// shape returned "" and predicateToExpr filtered the empty
	// expression out, silently dropping the rule. A rule that does
	// nothing is a control-authoring defect — surface it at compile
	// time instead of producing an evaluator that never fires.
	if field == "" && op != predicate.OpAnyIdentityMatch {
		return "", errors.New("rule has empty field name")
	}

	// Resolve field access and existence check using current scope.
	// fa/hf are kept as separate locals so existing call sites read
	// naturally; scopedFieldExprs is the structured form used where
	// the pair travels together.
	exprs := scopedFieldExprs(field, scopeVar)
	fa := exprs.access
	hf := exprs.exists

	// resolveValueExpr is the rule-aware right-hand-side resolver:
	// `value_from_param` references emit `params.<name>` so CEL reads
	// the param at evaluation time; plain `value` is treated as a
	// literal. Promoted from inline closure to a free function so the
	// 7+ call sites all bind to the same definition.
	resolveValueExpr := func(v any) (string, error) {
		return resolveValueExprFn(r, v)
	}

	unknown := unknownOnAbsent(field, scopeVar, hf)
	switch op {
	case predicate.OpEq:
		// Comparison operators (eq, gt, lt, gte, lte, in, contains)
		// are three-valued on a missing field: see unknownOnAbsent.
		// When the asset carries the field's domain object but not the
		// field, the leaf fires and the finding is classified
		// INDETERMINATE (FieldAbsent evidence) instead of passing
		// silently.
		if isEnumConstant(val) {
			// ponytail: case-insensitive for enum constants (PUBLIC_ONLY, CONNECT_SSH, etc.)
			return withUnknownOnAbsent(unknown)(resolveAndFormatBinary("op eq", "(%s && string(%s).upperAscii() == %s)", val, hf, fa, resolveValueExpr))
		}
		return withUnknownOnAbsent(unknown)(resolveAndFormatBinary("op eq", "(%s && %s == %s)", val, hf, fa, resolveValueExpr))
	case predicate.OpNe:
		// Fail-CLOSED semantics for OpNe (asymmetric vs OpEq): a
		// missing field is itself the violation
		// (`!hasField || field != value`). Security-critical
		// inequalities (require_tls=true, encryption_enabled=true)
		// interpret an absent field as "the safety property might
		// not hold," which is the reading the control author wanted.
		// The previous fail-open default produced silent-pass on
		// extractor drift.
		//
		// The asymmetry is intentional: OpEq says "match this
		// specific value" (absent field = no match), OpNe says
		// "this value must not be set" (absent field is suspicious
		// because the producer should have emitted it).
		if isEnumConstant(val) {
			return resolveAndFormatBinary("op ne", "(!(%s) || string(%s).upperAscii() != %s)", val, hf, fa, resolveValueExpr)
		}
		return resolveAndFormatBinary("op ne", "(!(%s) || %s != %s)", val, hf, fa, resolveValueExpr)
	case predicate.OpGt:
		return withUnknownOnAbsent(unknown)(resolveAndFormatBinary("op gt", "(%s && %s > %s)", val, hf, fa, resolveValueExpr))
	case predicate.OpLt:
		return withUnknownOnAbsent(unknown)(resolveAndFormatBinary("op lt", "(%s && %s < %s)", val, hf, fa, resolveValueExpr))
	case predicate.OpGte:
		return withUnknownOnAbsent(unknown)(resolveAndFormatBinary("op gte", "(%s && %s >= %s)", val, hf, fa, resolveValueExpr))
	case predicate.OpLte:
		return withUnknownOnAbsent(unknown)(resolveAndFormatBinary("op lte", "(%s && %s <= %s)", val, hf, fa, resolveValueExpr))
	case predicate.OpIn:
		return withUnknownOnAbsent(unknown)(resolveAndFormatBinary("op in", "(%s && %s in %s)", val, hf, fa, resolveValueExpr))
	case predicate.OpContains:
		return withUnknownOnAbsent(unknown)(resolveAndFormatBinary("op contains", "(%[1]s && (type(%[2]s) == type([]) ? %[3]s in %[2]s : (type(%[2]s) == type(\"\") ? string(%[2]s).contains(%[3]s) : false)))", val, hf, fa, resolveValueExpr))
	case predicate.OpMissing:
		return ruleToExprMissing(val, hf, fa)
	case predicate.OpPresent:
		return ruleToExprPresent(val, hf, fa)
	case predicate.OpListEmpty:
		return ruleToExprListEmpty(hf, fa), nil
	case predicate.OpNeqField:
		// Cross-field inequality. Both sides must exist for the
		// comparison to be meaningful — a missing target is treated as
		// "safe" (no violation by absence) so the negative operators
		// share a single, predictable convention.
		ofa, ohf, refErr := resolveCrossFieldRef(r, val, scopeVar)
		if refErr != nil {
			return "", fmt.Errorf("op neq_field: %w", refErr)
		}
		return fmt.Sprintf("(%s && %s && %s != %s)", hf, ohf, fa, ofa), nil
	case predicate.OpNotInField:
		// "source not in target list". Both sides must exist; missing
		// data does not produce a violation. Mirrors OpNeqField.
		ofa, ohf, refErr := resolveCrossFieldRef(r, val, scopeVar)
		if refErr != nil {
			return "", fmt.Errorf("op not_in_field: %w", refErr)
		}
		return fmt.Sprintf("(%s && %s && !(%s in %s))", hf, ohf, fa, ofa), nil
	case predicate.OpNotSubsetOfField:
		// "source list not subset of target list". Both sides must exist;
		// missing data does not produce a violation. Mirrors the other
		// negative cross-field operators.
		ofa, ohf, refErr := resolveCrossFieldRef(r, val, scopeVar)
		if refErr != nil {
			return "", fmt.Errorf("op not_subset_of_field: %w", refErr)
		}
		return fmt.Sprintf("(%s && %s && %s.exists(x, !(x in %s)))", hf, ohf, fa, ofa), nil
	case predicate.OpAnyInField:
		// field.exists(x, x in other) — true when the field (a list)
		// has at least one element that also appears in another list.
		// Both sides must be present; either missing → false.
		// Complement of OpNotSubsetOfField.
		ofa, ohf, refErr := resolveCrossFieldRef(r, val, scopeVar)
		if refErr != nil {
			return "", fmt.Errorf("op any_in_field: %w", refErr)
		}
		return fmt.Sprintf("(%s && %s && %s.exists(x, x in %s))", hf, ohf, fa, ofa), nil
	case predicate.OpAnyMatch:
		return ruleToExprAnyMatch(r, val, scopeVar, false, depth)
	case predicate.OpAnyIdentityMatch:
		// Explicit identity-iteration shorthand. Field can be empty
		// or "identities" — both mean the same thing. The control
		// author writes `op: any_identity_match` so the iteration
		// target is unambiguous, instead of relying on the legacy
		// silent default that any_match used to apply.
		return ruleToExprAnyMatch(r, val, scopeVar, true, depth)
	default:
		return "", fmt.Errorf("unsupported operator: %s", op)
	}
}

// resolveAndFormatBinary is the shared shape for the value-comparison
// operators (OpEq/OpNe/OpGt/OpLt/OpGte/OpLte/OpIn/OpContains): resolve
// the RHS via resolveValueExpr, then format with hf/fa/ve. The
// per-operator template captures both the existence guard and the
// comparison; OpEq/OpNe carry different fail-open / fail-closed
// semantics through their respective templates.
// unknownOnAbsent returns the CEL condition under which a comparison
// leaf's truth value is unknown because its field was not collected:
// the field is absent but the asset carries the field's domain object
// (the first segment under properties, e.g. properties.storage for
// properties.storage.controls.public_access_block.block_public_acls).
// Gating on the domain object keeps unrelated asset types (an IAM role
// has no storage object) from reporting every storage control as
// unknown. Nested any_match scopes keep two-valued semantics.
//
// Without this, `field: x, op: eq, value: false` passed silently when
// x was missing: a control that should have reported "cannot tell"
// reported "safe".
func unknownOnAbsent(field, scopeVar, hf string) string {
	if scopeVar != scopeVarTopLevel {
		return ""
	}
	parts := strings.Split(field, ".")
	if len(parts) < 3 || parts[0] != "properties" {
		return ""
	}
	domain := scopedHasField(parts[0]+"."+parts[1], scopeVarTopLevel)
	return fmt.Sprintf("(!(%s) && %s)", hf, domain)
}

// withUnknownOnAbsent ORs the unknown condition into a compiled
// comparison so a missing field fires the leaf (later classified
// INDETERMINATE) rather than evaluating to false.
func withUnknownOnAbsent(unknown string) func(string, error) (string, error) {
	return func(expr string, err error) (string, error) {
		if err != nil || unknown == "" {
			return expr, err
		}
		return "(" + expr + " || " + unknown + ")", nil
	}
}

func resolveAndFormatBinary(
	opName, template string,
	val any,
	hf, fa string,
	resolveValueExpr func(any) (string, error),
) (string, error) {
	ve, err := resolveValueExpr(val)
	if err != nil {
		return "", fmt.Errorf("%s: %w", opName, err)
	}
	return fmt.Sprintf(template, hf, fa, ve), nil
}

// ruleToExprMissing handles op:missing. When val is true (the default),
// the rule fires when the field is absent; with val=false, the rule
// fires when the field is present (logical complement).
func ruleToExprMissing(val any, hf, fa string) (string, error) {
	wantMissing, err := coerceBool(val, true)
	if err != nil {
		return "", fmt.Errorf("op missing: %w", err)
	}
	isMissing := fmt.Sprintf("(!(%s) || missing(%s))", hf, fa)
	if !wantMissing {
		return fmt.Sprintf("!(%s)", isMissing), nil
	}
	return isMissing, nil
}

// ruleToExprPresent handles op:present. Mirror of ruleToExprMissing —
// fires on presence by default, complement when val=false.
func ruleToExprPresent(val any, hf, fa string) (string, error) {
	wantPresent, err := coerceBool(val, true)
	if err != nil {
		return "", fmt.Errorf("op present: %w", err)
	}
	isPresent := fmt.Sprintf("(%s && !missing(%s))", hf, fa)
	if !wantPresent {
		return fmt.Sprintf("!(%s)", isPresent), nil
	}
	return isPresent, nil
}

// ruleToExprListEmpty handles op:list_empty.
//
// "empty" semantics:
//
//	field absent          → true  (nothing there to be non-empty)
//	collection size == 0  → true  (list/map/string with no elements)
//	not a collection type → true  (an int / bool / number can't
//	                               hold a list-shaped value, so
//	                               it's logically empty for the
//	                               purpose of this operator)
//
// size() errors on non-collection types, so the type guard must
// short-circuit before size() runs. CEL does not allow
// `string(type(x))` for a dyn-typed value, so the test is expressed
// as direct type-token equality. Each `type(literal)` resolves to a
// singleton type value at compile time, so the per-evaluation cost
// is just three pointer comparisons. The short-circuit chain is:
//  1. field absent              → true
//  2. type not list/map/string  → true
//  3. size() == 0               → true
//
// Non-empty collections fall through to false (= violation).
func ruleToExprListEmpty(hf, fa string) string {
	return fmt.Sprintf(
		"(!(%s) || !(type(%s) == type([]) || type(%s) == type({}) || type(%s) == type(\"\")) || size(%s) == 0)",
		hf, fa, fa, fa, fa,
	)
}

// resolveCrossFieldRef returns (accessExpr, existsExpr) for the right-hand
// side of a cross-field operator. A rule may target either:
//   - a sibling field on the same asset (`value: properties.foo` or any
//     other dotted path resolved via the active scope), or
//   - a control parameter (`value_from_param: bar`).
//
// `params` is always present in the activation, so the existence guard for
// a param ref is the literal `true` — the param itself is required to be
// declared in the control's `params:` block, so absence at evaluation time
// would be a control-load defect, not a data-shape question.
//
// Returns an error when value_from_param fails the safe-name check.
// The earlier shape emitted "params.__INVALID_PARAM_NAME__" plus the
// literal "false" so the surrounding CEL would fail-open and the
// upstream parser would later produce a generic syntax error far
// from the offending control. Routing the failure through the
// caller's error path means the failing rule and param are named in
// the diagnostic.
func resolveCrossFieldRef(r *policy.PredicateRule, val any, scopeVar string) (access, exists string, err error) {
	if r.ValueFromParam != "" {
		name := string(r.ValueFromParam)
		if !isSafeParamName(name) {
			return "", "", fmt.Errorf("invalid value_from_param %q: must match [A-Za-z0-9_.]+", name)
		}
		return "params." + name, "true", nil
	}
	// Cross-field references must arrive as strings. The earlier
	// fmt.Sprint shape silently coerced bools / numbers / nil into
	// CEL field accesses like "true", "0", "<nil>" — none of which
	// resolve to a real asset field, but all of which compiled
	// cleanly and produced a runtime miss. Reject the non-string
	// shape at compile time instead.
	other, ok := val.(string)
	if !ok {
		return "", "", fmt.Errorf("cross-field reference: expected string field path, got %T (%v)", val, val)
	}
	if !isSafeParamName(other) {
		return "", "", fmt.Errorf("invalid cross-field reference %q: must match [A-Za-z0-9_.]+", other)
	}
	return scopedFieldAccess(other, scopeVar), scopedHasField(other, scopeVar), nil
}

// coerceBool returns val as a Go bool. It accepts native bool and the
// case-insensitive strings "true"/"false" — YAML round-trips can leave a
// boolean literal as either, depending on whether the author quoted the
// value. nil falls back to defaultVal so callers can pick the
// "unspecified" semantics (e.g. op: missing with no value defaults to
// "field must be missing"). Any other type or unrecognized string is a
// compilation error rather than a silent default.
func coerceBool(val any, defaultVal bool) (bool, error) {
	switch v := val.(type) {
	case nil:
		return defaultVal, nil
	case bool:
		return v, nil
	case string:
		trimmed := strings.TrimSpace(v)
		if strings.EqualFold(trimmed, "true") {
			return true, nil
		}
		if strings.EqualFold(trimmed, "false") {
			return false, nil
		}
		return false, fmt.Errorf("expected bool or \"true\"/\"false\" string, got %q", v)
	default:
		return false, fmt.Errorf("expected bool or \"true\"/\"false\" string, got %T", val)
	}
}

// ruleToExprAnyMatch compiles an any_match rule into a CEL exists() macro.
// The nested predicate is compiled with "__id" scope so field references
// resolve against the iterator variable. The list to iterate is
// determined by r.Field — previously the implementation hardcoded
// "identities", which silently broke any_match on any other list field
// (per-resource lists, asset properties, etc.) by always testing the
// identities slot regardless of what the rule asked for.
//
// `identityShorthand=true` means the caller used the explicit
// any_identity_match operator: an empty Field defaults to
// `identities` without erroring. With identityShorthand=false (plain
// any_match), an empty Field is now an error — silent defaulting
// produced controls that compiled cleanly but iterated the wrong
// list.
func ruleToExprAnyMatch(r *policy.PredicateRule, val any, outerScope string, identityShorthand bool, depth int) (string, error) {
	var nested *policy.UnsafePredicate
	switch v := val.(type) {
	case *policy.UnsafePredicate:
		nested = v
		if nested.IsEmpty() {
			return "", errors.New("any_match: nested predicate has no rules")
		}
	case policy.UnsafePredicate:
		nested = &v
		if nested.IsEmpty() {
			return "", errors.New("any_match: nested predicate has no rules")
		}
	default:
		parsed, err := parseNestedPredicate(val)
		if err != nil {
			return "", fmt.Errorf("any_match: %w", err)
		}
		if parsed == nil {
			return "", errors.New("any_match: nil nested predicate")
		}
		// Reject predicates that contain no logic at the parse
		// boundary. Without this, an empty parsed predicate would
		// surface downstream as "empty nested predicate" — two
		// layers removed from the real cause.
		if parsed.IsEmpty() {
			return "", errors.New("any_match: nested predicate has no rules")
		}
		nested = parsed
	}

	// Compile the nested predicate with "__id" scope — field references
	// like "type", "id", "purpose" will resolve to __id["type"], etc.
	// Forward depth+1 so any_match / any_identity_match comprehensions
	// count toward the maxPredicateDepth cap. The earlier shape
	// hardcoded depth=1 here, which let a chain of nested any_match
	// rules bypass the cap and reach unbounded recursion — a stack-
	// overflow vector at compile time.
	innerExpr, err := predicateToExpr(*nested, ScopeVarItem, depth+1)
	if err != nil {
		return "", fmt.Errorf("any_match: %w", err)
	}
	if innerExpr == "" || innerExpr == "false" {
		return "", errors.New("any_match: empty nested predicate")
	}

	field := r.Field.String()
	if field == "" {
		if !identityShorthand {
			// Plain any_match without an explicit field used to
			// default silently to `identities`, which broke any
			// control that intended to iterate a different list.
			// Reject so the author rewrites with an explicit field
			// (or switches to any_identity_match).
			return "", errors.New("any_match: `field` is required (use `any_identity_match` for the identities-list shorthand)")
		}
		// any_identity_match: identities-list shorthand.
		return fmt.Sprintf("identities.exists(__id, %s)", innerExpr), nil
	}
	fa := scopedFieldAccess(field, outerScope)
	hf := scopedHasField(field, outerScope)
	return fmt.Sprintf("(%s && %s.exists(__id, %s))", hf, fa, innerExpr), nil
}

// parseNestedPredicate converts a raw value (map[string]any from YAML) into
// a typed UnsafePredicate. Uses YAML round-trip for correct struct mapping.
func parseNestedPredicate(v any) (*policy.UnsafePredicate, error) {
	if v == nil {
		return nil, nil
	}

	// The value is a map[string]any with keys "any" and/or "all".
	// We need to convert this into a policy.UnsafePredicate.
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("any_match value must be a map, got %T", v)
	}

	pred := &policy.UnsafePredicate{}
	if anyRules, hasAny := m["any"]; hasAny {
		rules, err := parseRuleList(anyRules, "any")
		if err != nil {
			return nil, fmt.Errorf("any_match.any: %w", err)
		}
		pred.Any = rules
	}
	if allRules, hasAll := m["all"]; hasAll {
		rules, err := parseRuleList(allRules, "all")
		if err != nil {
			return nil, fmt.Errorf("any_match.all: %w", err)
		}
		pred.All = rules
	}
	return pred, nil
}

// parseRuleList converts a raw []any (from YAML) into
// []PredicateRule. The breadcrumb argument identifies the rule's
// position within the nesting tree (e.g. `any[2].all[0]`) and is
// prepended to every error returned from this call so a CEL author
// debugging a deep predicate sees exactly which rule failed —
// without it, a parse error in a nested any-of-all block surfaced
// as a generic "rule must be a map" with no path context.
func parseRuleList(v any, breadcrumb string) ([]policy.PredicateRule, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: expected list, got %T", breadcrumb, v)
	}
	if len(list) == 0 {
		return nil, nil
	}

	rules := make([]policy.PredicateRule, 0, len(list))
	for i, item := range list {
		rule, err := parseOneRule(item, fmt.Sprintf("%s[%d]", breadcrumb, i))
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

func parseOneRule(item any, crumb string) (policy.PredicateRule, error) {
	m, ok := item.(map[string]any)
	if !ok {
		return policy.PredicateRule{}, fmt.Errorf("%s: rule must be a map, got %T", crumb, item)
	}

	rule := policy.PredicateRule{}
	if field, ok := m["field"].(string); ok {
		rule.Field = predicate.NewFieldPath(field)
	}
	if op, ok := m["op"].(string); ok {
		rule.Op = predicate.Operator(op)
	}
	if val, hasVal := m["value"]; hasVal {
		rule.Value = policy.NewOperand(val)
	}
	if vfp, ok := m["value_from_param"].(string); ok {
		rule.ValueFromParam = predicate.ParamRef(vfp)
	}
	if anyBlock, hasAny := m["any"]; hasAny {
		nested, err := parseRuleList(anyBlock, crumb+".any")
		if err != nil {
			return policy.PredicateRule{}, err
		}
		rule.Any = nested
	}
	if allBlock, hasAll := m["all"]; hasAll {
		nested, err := parseRuleList(allBlock, crumb+".all")
		if err != nil {
			return policy.PredicateRule{}, err
		}
		rule.All = nested
	}
	return rule, nil
}

// isEnumConstant returns true if v is a string of uppercase ASCII letters,
// digits, and underscores — the convention for cloud API enum values
// (PUBLIC_ONLY, CONNECT_SSH, COGNITO_USER_POOLS). Controls match these;
// collectors emit whatever the API returns. The compiler normalizes at the
// boundary via upperAscii() so neither side needs to know the other's case.
func isEnumConstant(v any) bool {
	s, ok := v.(string)
	if !ok || len(s) < 2 {
		return false
	}
	for _, c := range s {
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}
