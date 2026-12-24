// Package cmdutil provides shared CLI utilities for Stave commands.
package cmdutil

// AnnotationSanitizeAware marks a command that actually implements
// --sanitize behavior. Commands without this annotation reject the
// flag with exit 2 so operators don't get a false sense of redaction.
const AnnotationSanitizeAware = "stave:sanitize-aware"
