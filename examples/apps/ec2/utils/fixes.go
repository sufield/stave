package utils

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/sufield/remediation/ec2"
)

// SaveFixes saves the fix for each finding. The screen and details views print them.
func SaveFixes(ctx context.Context, db *sql.DB, fixes []ec2.Fix) error {
	if len(fixes) == 0 {
		return nil // a nil list is JSON null, which json_each reads as one row
	}
	all, err := json.Marshal(fixes)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO fixes
		SELECT value ->> 'Instance', value ->> 'Control', value ->> 'Problem', value ->> 'Why', value ->> 'Role',
		       nullif(value -> 'Commands', 'null'), nullif(value -> 'Undo', 'null'),
		       nullif(value -> 'Affects', 'null'), value ->> 'Details', value ->> 'NoFix'
		FROM json_each(?)`, string(all))
	return err
}
