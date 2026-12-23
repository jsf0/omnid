#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
  char path[64], target[256];
  int fd;
  ssize_t n;
  if (argc != 2) {
    return 2;
  }
  fd = atoi(argv[1]);
  snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
  n = readlink(path, target, sizeof target - 1);
  if (n < 0) {
    puts("sentinel=absent");
    return 0;
  }
  target[n] = '\0';
  printf("sentinel=%s target=%s\n",
         strcmp(target, "/dev/null") == 0 ? "present" : "other", target);
  return 0;
}
