// Package ops holds the stave CLI's command logic that is not part of the
// pkg/stave library API: acceptance-file editing, baseline files, gate
// rendering and similar per-command glue. Each subpackage serves one
// command group. cmd/ imports these packages; they never import cmd/.
package ops
