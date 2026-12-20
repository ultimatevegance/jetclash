// Run only from a temporary app or a copy of its helper. No authorization,
// LaunchDaemon registration, privileged operation, or system settings.
#import "local.h"
#include <assert.h>

int main(int argc, const char **argv) {
    @autoreleasepool {
        assert(argc == 2);
        char exe[PATH_MAX], real[PATH_MAX];
        uint32_t size = sizeof(exe);
        assert(!_NSGetExecutablePath(exe, &size) && realpath(exe, real));
        NSString *image = @(real);
        BOOL helper = [image.lastPathComponent isEqual:@"jetclash-service"];
        NSString *app = image.stringByDeletingLastPathComponent.stringByDeletingLastPathComponent
            .stringByDeletingLastPathComponent;
        NSString *path = helper ? image : app;
        uint8_t hash[20], other[20];
        if (!strcmp(argv[1], "reject")) {
            assert(!localCode(path, helper, getpid(), getuid(), hash));
            return 0;
        }
        assert(!strcmp(argv[1], "accept"));
        assert(localCode(path, helper, getpid(), getuid(), hash));
        assert(localCode(path, helper, 0, 0, other) && !memcmp(other, hash, 20));
        assert(!localCode(path, !helper, 0, 0, other));
        assert(!localCode(path, helper, getpid(), getuid() + 1, other));
        assert(!localCode(path, helper, -1, getuid(), other));
        if (!helper) {
            NSString *service = [image.stringByDeletingLastPathComponent
                                 stringByAppendingPathComponent:@"jetclash-service"];
            assert(localCode(service, YES, 0, 0, other));
            assert(memcmp(hash, other, 20));
            assert(!localCode(service, YES, getpid(), getuid(), other));
        }
        return 0;
    }
}
