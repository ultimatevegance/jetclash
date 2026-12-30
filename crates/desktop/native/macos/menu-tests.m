// SPDX-License-Identifier: GPL-3.0-only
// Run in a separate process on the main thread. No status item, global
// input, application activation, or visible window is required.
#import "menu.m"
#include <assert.h>

@interface TestTarget : NSObject
@property(nonatomic) NSInteger count;
@end
@implementation TestTarget
- (void)toggle:(NSMenuItem *)sender { self.count += 1; }
@end

static void tracking(NSMenu *root) {
    NSMenu *a = [[NSMenu alloc] initWithTitle:@"A"];
    NSMenu *b = [[NSMenu alloc] initWithTitle:@"B"];
    jc_menu_watch(root);
    jc_menu_watch_group(root, a, 1);
    jc_menu_watch_group(root, b, 2);
    JCMenuTracking *state = objc_getAssociatedObject(root, &trackingKey);
    NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
    assert(!jc_menu_tracking(root));
    [center postNotificationName:NSMenuDidBeginTrackingNotification object:root];
    assert(jc_menu_tracking(root));
    [a.delegate menuWillOpen:a];
    state.opened += 1; // A brief pass across the item must not enqueue work.
    assert(!jc_menu_take_preview(root));
    [a.delegate menuDidClose:a];
    state.opened -= 2;
    assert(!jc_menu_take_preview(root));
    [a.delegate menuWillOpen:a];
    [b.delegate menuWillOpen:b];
    [a.delegate menuDidClose:a]; // Late close of the previous menu.
    state.opened -= 1;
    assert(jc_menu_take_preview(root) == 2);
    assert(!jc_menu_take_preview(root));
    [b.delegate menuDidClose:b];
    [a.delegate menuWillOpen:a];
    state.opened -= 1;
    [center postNotificationName:NSMenuDidEndTrackingNotification object:root];
    assert(!jc_menu_tracking(root) && !jc_menu_take_preview(root));
    [center postNotificationName:NSMenuDidBeginTrackingNotification object:root];
    assert(!jc_menu_take_preview(root));
    [a.delegate menuWillOpen:a];
    state.opened -= 1;
    assert(jc_menu_take_preview(root) == 1);
    [center postNotificationName:NSMenuDidEndTrackingNotification object:root];
}

static void compactMenu(NSMenu *root) {
    NSMenuItem *header = [root addItemWithTitle:@"Show JetClash" action:nil keyEquivalent:@""];
    jc_menu_header(header, @"Core running", false, 90);
    [root addItem:NSMenuItem.separatorItem];
    [root addItemWithTitle:@"Stop core" action:nil keyEquivalent:@""];
    NSMenuItem *mode = [root addItemWithTitle:@"Proxy mode" action:nil keyEquivalent:@""];
    mode.submenu = [NSMenu new];
    jc_menu_pair(mode, mode.title, @"Global");
    NSMenuItem *group = [root addItemWithTitle:@"Cloudflare" action:nil keyEquivalent:@""];
    jc_menu_group(group, @"Cloudflare", @"Proxies", @"45 ms");
    NSMenu *nodes = [NSMenu new];
    nodes.autoenablesItems = NO;
    group.submenu = nodes;
    NSArray *names = @[@"Proxies", @"DIRECT", @"HK", @"JP", @"SG", @"TW", @"US"];
    for (NSString *name in names) jc_menu_reserve_node(nodes, name);
    NSMenuItem *test = [nodes addItemWithTitle:@"Test latency" action:nil keyEquivalent:@""];
    jc_menu_test(test, test.title);
    [nodes addItem:NSMenuItem.separatorItem];
    for (NSString *name in names) {
        NSMenuItem *item = [nodes addItemWithTitle:name action:nil keyEquivalent:@""];
        item.state = item == [nodes itemAtIndex:2] ? NSControlStateValueOn : NSControlStateValueOff;
        jc_menu_node(item, name, @"107 ms", 1);
        assert(item.view == nil && [item.accessibilityLabel containsString:@"107 ms"]);
    }
    TestTarget *target = [TestTarget new];
    [root addItem:NSMenuItem.separatorItem];
    NSMenuItem *proxy = [root addItemWithTitle:@"System proxy" action:@selector(toggle:) keyEquivalent:@""];
    proxy.target = target;
    proxy.state = NSControlStateValueOn;
    assert(!proxy.view && proxy.state == NSControlStateValueOn);
    [root performActionForItemAtIndex:[root indexOfItem:proxy]];
    assert(target.count == 1);
    assert(!group.view && !test.view && !header.view);
    [NSNotificationCenter.defaultCenter postNotificationName:NSMenuDidBeginTrackingNotification object:root];
    assert([header.toolTip containsString:@"00:01:"]);
    [NSNotificationCenter.defaultCenter postNotificationName:NSMenuDidEndTrackingNotification object:root];
    CGFloat main = root.size.width, sub = nodes.size.width;
    printf("AppKit menu widths: %.1f pt, %.1f pt\n", main, sub);
    assert(main <= 300 && sub <= 180);
    jc_menu_group(group, @"Cloudflare", @"Proxies", @"1234 ms");
    assert([group.accessibilityLabel hasSuffix:@"1234 ms"]);
    assert(root.size.width <= main + 1);
    NSMenuItem *selected = [nodes itemAtIndex:2];
    // Restored readings must leave enough room for the AppKit checkmark
    // and be replaced in place as a preview completes.
    jc_menu_group(group, @"Cloudflare", @"Proxies", @"1234 ms*");
    jc_menu_node(selected, selected.title, @"1234 ms*", 3);
    assert([group.accessibilityLabel hasSuffix:@"1234 ms*"]);
    assert([selected.accessibilityLabel hasSuffix:@"1234 ms*"]);
    assert(root.size.width <= main + 1 && nodes.size.width <= sub + 1);
    assert(selected.state == NSControlStateValueOn);
    jc_menu_node(selected, selected.title, @"999 ms", 3);
    assert([selected.accessibilityLabel hasSuffix:@"999 ms"]);
    assert(selected.state == NSControlStateValueOn && nodes.size.width <= sub + 1);
    NSString *longName = @"🇭🇰 香港 · Very long proxy with a unique suffix 02";
    jc_menu_reserve_node(nodes, longName);
    jc_menu_node(selected, longName, @"99 ms", 1);
    assert([selected.toolTip containsString:longName]);
    assert([selected.attributedTitle.string containsString:@"02"]);
    jc_menu_group(group, @"GLOBAL", longName, @"149 ms");
    assert([group.attributedTitle.string containsString:@"02"]);
    assert([group.toolTip containsString:longName]);
    assert(nodes.size.width <= 250);
}

// Measure every intermediate AppKit layout, not just the settled width.
// During tracking the widest temporary title can leave an empty right gutter.
static void liveNodeWidths(void) {
    NSMenu *nodes = [NSMenu new];
    nodes.autoenablesItems = NO;
    NSArray<NSString *> *names = @[@"中国香港-HK-2-流量倍率:0.7", @"日本-FW-JP4-流量倍率:0.6",
                                   @"🇭🇰 Hong Kong · Very long proxy with a unique suffix 02"];
    for (NSString *name in names) jc_menu_reserve_node(nodes, name);
    NSMenuItem *test = [nodes addItemWithTitle:@"Test latency" action:nil keyEquivalent:@""];
    jc_menu_test(test, test.title);
    [nodes addItem:NSMenuItem.separatorItem];
    for (NSString *name in names) {
        NSMenuItem *item = [nodes addItemWithTitle:name action:nil keyEquivalent:@""];
        jc_menu_node(item, name, @"—", 0);
    }
    [nodes itemAtIndex:2].state = NSControlStateValueOn;
    [nodes addItemWithTitle:@"Show all proxies…" action:nil keyEquivalent:@""];
    CGFloat width = nodes.size.width;
    __block CGFloat peak = 0;
    NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
    id observer = [center addObserverForName:NSMenuDidChangeItemNotification object:nodes
        queue:nil usingBlock:^(NSNotification *note) {
            NSMenu *menu = note.object;
            peak = MAX(peak, menu.size.width);
        }];
    NSArray<NSString *> *readings = @[@"…", @"177 ms", @"Timeout", @"1234 ms*", @"Failed", @"—"];
    const int tones[] = {4, 1, 3, 3, 3, 0};
    for (NSUInteger i = 0; i < readings.count; i++) {
        for (NSUInteger j = 0; j < names.count; j++) {
            NSMenuItem *item = [nodes itemAtIndex:j + 2];
            jc_menu_node(item, names[j], readings[i], tones[i]);
            assert([item.accessibilityLabel hasSuffix:readings[i]]);
            assert([item.accessibilityLabel hasPrefix:names[j]]);
        }
    }
    [center removeObserver:observer];
    printf("AppKit node updates: %.1f pt, peak %.1f pt\n", width, peak);
    assert(peak > 0 && peak <= width + 1 && width <= 250);
    assert([nodes itemAtIndex:2].state == NSControlStateValueOn);
}

int main(void) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        NSMenu *root = [[NSMenu alloc] initWithTitle:@"JetClash"];
        root.autoenablesItems = NO;
        tracking(root);
        compactMenu(root);
        liveNodeWidths();
        puts("PASS: native checks, compact widths, preview cancellation and in-place readings");
    }
    return 0;
}
