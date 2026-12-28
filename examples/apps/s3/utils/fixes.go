package utils

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/sufield/remediation/s3"
)

// SaveFixes saves the fix for each finding. The screen and details views print
// them. A finding without a fix is an error: the screen would not show it.
func SaveFixes(ctx context.Context, db *sql.DB, fixes []s3.Fix) error {
	if len(fixes) == 0 {
		return nil // a nil list is JSON null, which json_each reads as one row
	}
	for _, f := range fixes {
		if f.NoFix != "" {
			return fmt.Errorf("no fix for %s on %s: %s", f.Control, f.Bucket, f.Details)
		}
	}
	all, err := json.Marshal(fixes)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO fixes
		SELECT value ->> 'Bucket', value ->> 'Control', value ->> 'Problem', value ->> 'Why',
		       value -> 'Closes', value -> 'Commands', value -> 'Undo',
		       nullif(value -> 'Affects', 'null'), value ->> 'Details'
		FROM json_each(?)`, string(all))
	return err
}
