#include <errno.h>

int
kevent()
{
    errno = EIO;
    return -1;
}
