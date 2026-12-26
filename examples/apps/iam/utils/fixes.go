package utils

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/sufield/remediation/iam"
)

// Fix is the remedy for one finding or, in NoFix, why there is none.
type Fix struct {
	iam.Fix
	NoFix string
}

// SaveFixes saves the fix for each finding. The how_to_fix view prints them.
func SaveFixes(ctx context.Context, db *sql.DB, fixes []Fix) error {
	if len(fixes) == 0 {
		return nil // a nil list is JSON null, which json_each reads as one row
	}
	all, err := json.Marshal(fixes)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO fixes
		SELECT value ->> 'Principal', value ->> 'Control', value ->> 'Summary', value -> 'Commands',
		       value -> 'Undo', value -> 'Affects', value -> 'Warnings', value ->> 'NoFix'
		FROM json_each(?)`, string(all))
	return err
}
