#include <pwd.h>
#include <signal.h>
#include <sys/socket.h>
#include <stddef.h>
#include <stdio.h>

int main(void) {
    printf("sizeof_passwd=0x%zx\n", sizeof(struct passwd));
    printf("pw_uid=0x%zx pw_gid=0x%zx\n",
           offsetof(struct passwd, pw_uid), offsetof(struct passwd, pw_gid));
    printf("SOCK_STREAM=0x%x SOCK_CLOEXEC=0x%x\n", SOCK_STREAM, SOCK_CLOEXEC);
    printf("SIGTERM=0x%x SIGPIPE=0x%x\n", SIGTERM, SIGPIPE);
    return 0;
}
