// Package cmdutil provides shared CLI utilities for Stave commands.
package cmdutil

// AnnotationSanitizeAware marks a command that actually implements
// --sanitize behavior. Commands without this annotation reject the
// flag with exit 2 so operators don't get a false sense of redaction.
const AnnotationSanitizeAware = "stave:sanitize-aware"

// AnnotationNoNames marks a command that reads no snapshot and nothing made
// from one, so STAVE_SANITIZE has nothing to mask in it.
const AnnotationNoNames = "stave:no-names"

// AnnotationGroup marks a command that only groups others: it prints its help.
const AnnotationGroup = "stave:group"

// AnnotationWritesFile marks a command that writes the file its flags name, so
// --allow-symlink-output has a meaning there.
const AnnotationWritesFile = "stave:writes-file"
