package lab

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// WaitForFix waits until a person has run the printed command and pressed
// Enter. With no terminal there is no person (CI), so the lab runs the same
// command itself, read from the database the report was printed from.
func WaitForFix(ctx context.Context, dbPath string) error {
	stdin, err := os.Stdin.Stat()
	if err != nil {
		return err
	}
	if stdin.Mode()&os.ModeCharDevice == 0 { // Compose gives a pipe when there is no terminal
		return runFixes(ctx, dbPath)
	}
	fmt.Print("\nRun the command above in another terminal (make shell). Then press Enter to check again. ")
	enter := make(chan error, 1)
	go func() {
		_, err := bufio.NewReader(os.Stdin).ReadString('\n')
		enter <- err
	}()
	select {
	case <-ctx.Done():
		return errors.New("interrupted while waiting for the fix")
	case err := <-enter:
		return err
	}
}

// runFixes runs every command in the report, exactly as printed.
func runFixes(ctx context.Context, dbPath string) error {
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	var script string // one command per line
	if err := db.QueryRowContext(ctx, `SELECT coalesce(group_concat(value, char(10) ORDER BY instance, control, key), '')
		FROM fixes, json_each(commands)`).Scan(&script); err != nil {
		return err
	}
	fmt.Println("\nNo terminal is attached, so the lab, not a person, runs the command above:")
	for _, command := range strings.Split(script, "\n") {
		fmt.Println("  " + command)
		if _, err := awsShell(ctx, command); err != nil {
			return fmt.Errorf("the printed command failed: %w", err)
		}
	}
	return nil
}

// awsShell runs one command in the shell that make shell opens, so the AWS
// CLI talks to the emulator only, and returns its output.
func awsShell(ctx context.Context, command string) (string, error) {
	out, err := exec.CommandContext(ctx, "lab/aws-shell.sh", "-c", command).Output()
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) {
		err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exit.Stderr)))
	}
	return strings.TrimSpace(string(out)), err
}
