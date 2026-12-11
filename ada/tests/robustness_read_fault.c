#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static ssize_t (*real_read)(int, void *, size_t);
static void *libc_handle;
static int marked_reads;

ssize_t
read(int fd, void *buf, size_t n)
{
    const char *mode;
    struct stat st;

    if (real_read == NULL) {
        libc_handle = dlopen("libc.so", 1);
        if (libc_handle == NULL) {
            errno = ENOSYS;
            return -1;
        }
        real_read = (ssize_t (*)(int, void *, size_t))dlsym(libc_handle, "read");
    }
    mode = getenv("OMNID_READ_FAULT");
    if (mode != NULL && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_size == 1048576 && n == 4096) {
        marked_reads++;
        if (marked_reads == 2) {
            if (strcmp(mode, "error") == 0) {
                errno = EIO;
                return -1;
            }
            if (strcmp(mode, "eof") == 0)
                return 0;
        }
    }
    return real_read(fd, buf, n);
}
