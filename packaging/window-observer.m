// Observe only the specified child's window metadata. No pixels, AppleScript,
// accessibility permission, simulated keystrokes or system preference writes.
#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Metal/Metal.h>
#import <libproc.h>

int main(int argc, const char **argv) {
    @autoreleasepool {
        if (argc == 1) return MTLCreateSystemDefaultDevice() ? 0 : 2;
        if (argc != 4) return 3;
        pid_t pid = [@(argv[1]) intValue];
        if (pid <= 1) return 4;
        NSRunningApplication *app = [NSRunningApplication runningApplicationWithProcessIdentifier:pid];
        NSString *action = @(argv[3]);
        BOOL hidden = [action isEqualToString:@"hidden"];
        BOOL probe = hidden || [action isEqualToString:@"visible"];
        if (!app || app.terminated || !app.finishedLaunching) return probe ? 1 : 5;
        char path[PROC_PIDPATHINFO_MAXSIZE], resolved[PATH_MAX];
        if (proc_pidpath(pid, path, sizeof(path)) <= 0 || !realpath(path, resolved) ||
            strcmp(resolved, argv[2]) != 0) return 6;
        if (!app.bundleIdentifier && probe) return 1;
        if (![app.bundleIdentifier isEqualToString:@"app.justus.JetClash"]) return 12;
        if ([action isEqualToString:@"quit"]) return [app terminate] ? 0 : 8;
        if (!probe) return 9;
        NSArray *windows = CFBridgingRelease(CGWindowListCopyWindowInfo(
            kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements, kCGNullWindowID));
        if (!windows) return 10;
        NSUInteger count = 0;
        for (NSDictionary *window in windows) {
            if ([window[(__bridge NSString *)kCGWindowOwnerPID] intValue] != pid ||
                [window[(__bridge NSString *)kCGWindowLayer] intValue] != 0) continue;
            CGRect rect;
            NSDictionary *bounds = window[(__bridge NSString *)kCGWindowBounds];
            if (bounds && CGRectMakeWithDictionaryRepresentation((__bridge CFDictionaryRef)bounds, &rect)
                && rect.size.width >= 800 && rect.size.height >= 540) count++;
        }
        if (count > 1) return 11;
        if (hidden) return app.hidden && count == 0 ? 0 : 1;
        return !app.hidden && count == 1 ? 0 : 1;
    }
}
