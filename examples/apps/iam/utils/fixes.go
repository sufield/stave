package utils

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/sufield/remediation/iam"
)

// Fix is the remedy for one finding or, in NoFix, what to do when there is
// none; Details then says why.
type Fix struct {
	iam.Fix
	NoFix string
}

// SaveFixes saves the fix for each finding. The screen and details views print them.
func SaveFixes(ctx context.Context, db *sql.DB, fixes []Fix) error {
	if len(fixes) == 0 {
		return nil // a nil list is JSON null, which json_each reads as one row
	}
	all, err := json.Marshal(fixes)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO fixes
		SELECT value ->> 'Principal', value ->> 'Control', value ->> 'Problem', value ->> 'Why',
		       nullif(value -> 'Before', 'null'), nullif(value -> 'Commands', 'null'), nullif(value -> 'Undo', 'null'),
		       nullif(value -> 'Affects', 'null'), nullif(value -> 'Notes', 'null'), value ->> 'Details', value ->> 'NoFix'
		FROM json_each(?)`, string(all))
	return err
}
