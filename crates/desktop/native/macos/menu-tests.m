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

static NSData *render(NSView *row) {
    NSBitmapImageRep *pixels = [row bitmapImageRepForCachingDisplayInRect:row.bounds];
    [row cacheDisplayInRect:row.bounds toBitmapImageRep:pixels];
    return [pixels representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
}

static void switches(NSMenu *root) {
    TestTarget *target = [TestTarget new];
    NSMenuItem *item = [root addItemWithTitle:@"System Proxy" action:@selector(toggle:) keyEquivalent:@""];
    item.target = target;
    jc_menu_switch(item, item.title, @"On", true);
    JCMenuSwitchRow *row = (JCMenuSwitchRow *)item.view;
    NSWindow *window = [[NSWindow alloc] initWithContentRect:row.frame styleMask:NSWindowStyleMaskBorderless
                                                     backing:NSBackingStoreBuffered defer:NO];
    [window.contentView addSubview:row];
    [window.contentView layoutSubtreeIfNeeded];
    [row updateTrackingAreas];
    assert(row.hoverArea && row.hoverArea.owner == row);
    NSPoint toggle = NSMakePoint(NSMidX(row.trackRect), NSMidY(row.trackRect));
    assert(toggle.x > 225 && NSPointInRect(toggle, row.bounds));
    assert([row hitTest:NSMakePoint(20, 12)] == row);
    assert([row hitTest:NSMakePoint(140, 12)] == row);
    assert([row hitTest:toggle] == row);
    assert([row hitTest:NSMakePoint(300, 12)] == nil);
    NSEvent *move = [NSEvent mouseEventWithType:NSEventTypeMouseMoved location:toggle modifierFlags:0
        timestamp:0 windowNumber:window.windowNumber context:nil eventNumber:0 clickCount:0 pressure:0];
    NSData *idle = render(row);
    [row mouseEntered:move];
    NSData *hover = render(row);
    assert(row.hovered && idle.length > 0 && ![idle isEqual:hover]);
    [row mouseExited:move];
    assert(!row.hovered && [idle isEqual:render(row)]);
    [row mouseMoved:move];
    assert(row.hovered);
    [NSNotificationCenter.defaultCenter postNotificationName:NSMenuDidEndTrackingNotification object:root];
    assert(!row.hovered);
    NSEvent *click = [NSEvent mouseEventWithType:NSEventTypeLeftMouseUp location:toggle modifierFlags:0
        timestamp:0 windowNumber:window.windowNumber context:nil eventNumber:0 clickCount:1 pressure:1];
    [row mouseUp:click];
    assert(target.count == 1 && row.confirmed);
    assert([row.accessibilityLabel isEqual:item.title] && [row.accessibilityValue isEqual:@"On"]);
    assert([row accessibilityPerformPress]);
    assert(target.count == 2 && row.confirmed);
    jc_menu_switch(item, item.title, @"Off", false);
    assert(row == item.view && !row.confirmed && [row.accessibilityValue isEqual:@"Off"]);
    assert(![idle isEqual:render(row)]);
    item.enabled = NO;
    jc_menu_switch(item, item.title, @"Off", false);
    [row mouseUp:click];
    assert(![row accessibilityPerformPress] && target.count == 2);
}

int main(void) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        NSMenu *root = [[NSMenu alloc] initWithTitle:@"JetClash"];
        root.autoenablesItems = NO;
        tracking(root);
        switches(root);
        puts("PASS: menu tracking, preview cancellation, switch hit testing, hover, click and accessibility");
    }
    return 0;
}
