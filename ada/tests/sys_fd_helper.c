#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv) {
  int fd;
  if (argc != 2) {
    return 2;
  }
  fd = atoi(argv[1]);
  if (fcntl(fd, F_GETFD) < 0 && errno == EBADF) {
    puts("sentinel=absent");
    return 0;
  }
  puts("sentinel=present");
  return 0;
}
