#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void openlog(const char *ident, int opt, int facility) {
    (void)ident; (void)opt; (void)facility;
}
void closelog(void) {}

void syslog(int priority, const char *format, ...) {
    const char *expected = "literal %s %n %%";
    (void)priority;
    if (format == NULL || strcmp(format, "%s") != 0) {
        fprintf(stderr, "FAIL dynamic-syslog-format\n");
        exit(91);
    }
    va_list ap;
    va_start(ap, format);
    const char *message = va_arg(ap, const char *);
    va_end(ap);
    if (message == NULL || strcmp(message, expected) != 0) {
        fprintf(stderr, "FAIL syslog-message-not-literal-data\n");
        exit(92);
    }
    printf("PASS syslog-fixed-format-and-literal-data\n");
}
