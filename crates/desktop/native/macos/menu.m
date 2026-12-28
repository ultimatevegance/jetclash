// SPDX-License-Identifier: GPL-3.0-only
#import <AppKit/AppKit.h>
#import <objc/runtime.h>

// Keep AppKit's own menu cells, highlight tracking, check states and key events.
// Only the attributed titles occupy these widths; AppKit adds the gutters.
static const CGFloat mainWidth = 280, nodeWidth = 220;

static NSAttributedString *text(NSString *value, NSFont *font, NSColor *color) {
    NSDictionary *attrs = color ? @{NSFontAttributeName: font, NSForegroundColorAttributeName: color}
                                : @{NSFontAttributeName: font};
    return [[NSAttributedString alloc] initWithString:value attributes:attrs];
}

// Never cut through a grapheme, especially a flag or a combined emoji in a node name.
static NSAttributedString *fit(NSAttributedString *value, CGFloat limit) {
    if (!value.length || value.size.width <= limit) return value;
    NSAttributedString *dots = [[NSAttributedString alloc] initWithString:@"…"
        attributes:[value attributesAtIndex:value.length - 1 effectiveRange:NULL]];
    NSUInteger lo = 0, hi = value.length;
    while (lo < hi) {
        NSUInteger mid = (lo + hi) / 2;
        NSRange cluster = [value.string rangeOfComposedCharacterSequenceAtIndex:mid];
        NSRange prefix = NSMakeRange(0, NSMaxRange(cluster));
        if ([value attributedSubstringFromRange:prefix].size.width + dots.size.width <= limit)
            lo = NSMaxRange(cluster);
        else
            hi = cluster.location;
    }
    NSMutableAttributedString *out = [[value attributedSubstringFromRange:NSMakeRange(0, lo)] mutableCopy];
    [out appendAttributedString:dots];
    return out;
}

static NSAttributedString *columns(NSAttributedString *left, NSAttributedString *right, CGFloat width) {
    CGFloat space = width - right.size.width;
    NSMutableAttributedString *line = [fit(left, space - 10) mutableCopy];
    if (!right.length) return line;
    NSFont *font = [NSFont menuFontOfSize:0];
    CGFloat kern = space - line.size.width - [@" " sizeWithAttributes:@{NSFontAttributeName:font}].width;
    [line appendAttributedString:[[NSAttributedString alloc] initWithString:@" "
        attributes:@{NSFontAttributeName:font, NSKernAttributeName:@(MAX(0, kern))}]];
    [line appendAttributedString:right];
    return line;
}

static NSAttributedString *attachment(NSImage *image) {
    NSTextAttachment *part = [NSTextAttachment new];
    part.image = image;
    part.bounds = NSMakeRect(0, -3, image.size.width, image.size.height);
    return [NSAttributedString attributedStringWithAttachment:part];
}

void jc_menu_pair(NSMenuItem *item, NSString *name, NSString *value, bool heading) {
    NSFont *caption = [NSFont systemFontOfSize:11.5 weight:NSFontWeightSemibold];
    NSAttributedString *left = text(name, heading ? caption : [NSFont menuFontOfSize:0],
                                    heading ? NSColor.labelColor : nil);
    NSAttributedString *right = text(value, heading ? caption : [NSFont systemFontOfSize:12.5],
                                    heading ? NSColor.labelColor : NSColor.secondaryLabelColor);
    item.attributedTitle = columns(left, fit(right, mainWidth * .63), mainWidth);
    item.accessibilityLabel = value.length ? [NSString stringWithFormat:@"%@, %@", name, value] : name;
    if (item.attributedTitle.length < name.length + value.length + 1 && value.length)
        item.toolTip = item.accessibilityLabel;
}

void jc_menu_group(NSMenuItem *item, NSString *name, NSString *selection, NSString *reading) {
    NSAttributedString *label = text(name, [NSFont menuFontOfSize:0], nil);
    NSAttributedString *path = text(selection, [NSFont systemFontOfSize:12.5], NSColor.secondaryLabelColor);
    NSFont *digits = [NSFont monospacedDigitSystemFontOfSize:12 weight:NSFontWeightMedium];
    NSAttributedString *ms = fit(text(reading, digits, NSColor.secondaryLabelColor), 75);
    CGFloat end = mainWidth - MAX(62, ms.size.width + 10);
    CGFloat available = end - MIN(104, label.size.width) - 10;
    item.attributedTitle = columns(columns(label, fit(path, available), end), ms, mainWidth);
    item.accessibilityLabel = [NSString stringWithFormat:@"%@, %@, %@", name, selection, reading];
    if (item.attributedTitle.length < name.length + selection.length + reading.length + 2)
        item.toolTip = item.accessibilityLabel;
}

void jc_menu_note(NSMenuItem *item, NSString *value, bool footer) {
    NSFont *font = [NSFont systemFontOfSize:footer ? 11.5 : 12 weight:footer ? NSFontWeightRegular : NSFontWeightSemibold];
    NSAttributedString *full = text(value, font, NSColor.labelColor);
    NSAttributedString *line = fit(full, nodeWidth);
    // Keep paths on one line. A translated hint can wrap at a word boundary
    // instead of stretching the whole submenu.
    if (footer && line != full) {
        NSUInteger split = [full lineBreakBeforeIndex:line.length withinRange:NSMakeRange(0, full.length)];
        if (split > 0 && split < full.length) {
            NSMutableAttributedString *wrapped = [full mutableCopy];
            [wrapped insertAttributedString:text(@"\n", font, nil) atIndex:split];
            line = wrapped;
        }
    }
    item.attributedTitle = line;
    item.accessibilityLabel = value;
    if (line != full && line.length <= full.length) item.toolTip = value;
}

void jc_menu_test(NSMenuItem *item, NSString *name) {
    item.title = name;
    item.accessibilityLabel = name;
    if (@available(macOS 12, *)) {
        NSImage *bolt = [NSImage imageWithSystemSymbolName:@"bolt" accessibilityDescription:nil];
        if (!bolt) return;
        __weak NSMenuItem *weakItem = item;
        NSImage *image = [NSImage imageWithSize:NSMakeSize(15, 15) flipped:NO drawingHandler:^BOOL(NSRect rect) {
            NSColor *ink = weakItem.highlighted ? NSColor.selectedMenuItemTextColor : NSColor.systemBlueColor;
            NSImageSymbolConfiguration *config = [NSImageSymbolConfiguration configurationWithPaletteColors:@[ink]];
            [[bolt imageWithSymbolConfiguration:config] drawInRect:rect];
            return YES;
        }];
        image.cacheMode = NSImageCacheNever;
        item.attributedTitle = columns(text(name, [NSFont systemFontOfSize:13 weight:NSFontWeightMedium], nil),
                                       attachment(image), nodeWidth);
    }
}

// In a tracking menu the switch cannot take keyboard focus. Send its VoiceOver
// action through the same target as a click without optimistic state changes.
@interface JCMenuSwitch : NSSwitch
@end

@implementation JCMenuSwitch
- (BOOL)accessibilityPerformPress {
    return self.enabled && self.target && [self sendAction:self.action to:self.target];
}
@end

// NSMenu provides the background and tracking. Give the switch the full row
// width so its track can align with the submenu chevrons.
@interface JCMenuSwitchRow : NSView
@property(nonatomic, weak) NSMenuItem *item;
@property(nonatomic, strong) NSSwitch *toggle;
@property(nonatomic) NSControlStateValue confirmed;
@property(nonatomic, copy) NSString *status;
@end

@implementation JCMenuSwitchRow
- (void)layout {
    [super layout];
    NSRect alignment = [self.toggle alignmentRectForFrame:self.toggle.frame];
    // A small NSSwitch includes horizontal padding around the track.
    alignment.origin.x = NSMaxX(self.bounds) - 15.5 - alignment.size.width;
    alignment.origin.y = NSMidY(self.bounds) - alignment.size.height / 2;
    self.toggle.frame = [self.toggle frameForAlignmentRect:alignment];
}
- (void)drawRect:(NSRect)dirty {
    NSMenuItem *item = self.item;
    if (!item) return;
    NSRect area = self.bounds;
    BOOL selected = item.highlighted && item.enabled;
    if (selected) {
        NSMenuItemCell *cell = [[NSMenuItemCell alloc] initTextCell:@""];
        cell.menuItem = item;
        cell.bordered = YES;
        cell.highlighted = YES;
        [cell drawBorderAndBackgroundWithFrame:NSInsetRect(area, 5, 0) inView:self];
    }
    NSColor *ink = selected ? NSColor.selectedMenuItemTextColor : NSColor.labelColor;
    if (!item.enabled) ink = NSColor.disabledControlTextColor;
    // A menu can belong to a background app. AppKit then uses neutral tracks
    // for both states. Keep the native switch and provide a readable value.
    NSColor *valueColor = selected || !item.enabled ? ink :
        self.confirmed == NSControlStateValueOn ? NSColor.systemGreenColor : NSColor.secondaryLabelColor;
    NSAttributedString *status = fit(text(self.status, [NSFont systemFontOfSize:12 weight:NSFontWeightMedium], valueColor), 105);
    CGFloat x = NSMinX(self.toggle.frame) - 6 - status.size.width;
    [status drawAtPoint:NSMakePoint(x, round(NSMidY(area) - status.size.height / 2))];
    NSAttributedString *label = fit(text(item.title, [NSFont menuFontOfSize:0], ink), x - 28);
    [label drawAtPoint:NSMakePoint(18, round(NSMidY(area) - label.size.height / 2))];
}
- (void)activate:(NSSwitch *)sender {
    // Restore the last host-confirmed value until the action actually succeeds.
    sender.state = self.confirmed;
    NSMenuItem *item = self.item;
    NSMenu *menu = item.menu;
    if (!menu || !item.enabled) return;
    NSInteger index = [menu indexOfItem:item];
    if (index < 0) return;
    [menu performActionForItemAtIndex:index];
    [menu cancelTracking];
}
- (void)mouseUp:(NSEvent *)event {
    if (NSPointInRect([self convertPoint:event.locationInWindow fromView:nil], self.bounds))
        [self activate:self.toggle];
}
- (BOOL)acceptsFirstResponder {
    return self.item.enabled;
}
- (void)keyDown:(NSEvent *)event {
    NSString *key = event.charactersIgnoringModifiers;
    NSEventModifierFlags shortcuts = NSEventModifierFlagCommand | NSEventModifierFlagControl | NSEventModifierFlagOption;
    BOOL activate = [key isEqualToString:@"\r"] || [key isEqualToString:@" "] || [key isEqualToString:@"\x03"];
    if (self.item.highlighted && activate && !(event.modifierFlags & shortcuts)) {
        if (!event.isARepeat) [self activate:self.toggle];
        return;
    }
    [super keyDown:event];
}
@end

void jc_menu_switch(NSMenuItem *item, NSString *name, NSString *status, bool checked) {
    JCMenuSwitchRow *row = (JCMenuSwitchRow *)item.view;
    if (!row) {
        item.title = name;
        // The switch shows the state. Do not add a checkmark gutter to the
        // ordinary menu items on either side of these rows.
        item.onStateImage = [[NSImage alloc] initWithSize:NSMakeSize(1, 1)];
        row = [[JCMenuSwitchRow alloc] initWithFrame:NSMakeRect(0, 0, mainWidth, 24)];
        row.item = item;
        row.autoresizingMask = NSViewWidthSizable;
        row.toggle = [JCMenuSwitch new];
        row.toggle.controlSize = NSControlSizeSmall;
        [row.toggle sizeToFit];
        row.toggle.accessibilityLabel = name;
        row.toggle.target = row;
        row.toggle.action = @selector(activate:);
        [row addSubview:row.toggle];
        item.view = row;
    }
    row.status = status;
    row.confirmed = checked ? NSControlStateValueOn : NSControlStateValueOff;
    row.toggle.enabled = item.enabled;
    row.toggle.state = row.confirmed;
    row.needsDisplay = YES;
}

void jc_menu_node(NSMenuItem *item, NSString *name, NSString *reading, int tone) {
    NSAttributedString *node = text(name, [NSFont menuFontOfSize:0], nil);
    NSFont *font = [NSFont monospacedDigitSystemFontOfSize:11.5 weight:NSFontWeightSemibold];
    // VoiceOver cannot infer a measurement from a drawn attachment.
    item.accessibilityLabel = [NSString stringWithFormat:@"%@, %@", name, reading];
    item.toolTip = node.size.width > nodeWidth - 129 ? item.accessibilityLabel : nil;
    NSColor *color;
    switch (tone) {
        case 1: color = NSColor.systemGreenColor; break;
        case 2: color = NSColor.systemOrangeColor; break;
        case 3: color = NSColor.systemRedColor; break;
        case 4: color = NSColor.systemBlueColor; break;
        default:
            item.attributedTitle = columns(node, fit(text(reading, font, NSColor.secondaryLabelColor), 115), nodeWidth);
            return;
    }
    NSAttributedString *label = fit(text(reading, font, color), 105);
    NSSize size = NSMakeSize(MAX(56, ceil(label.size.width) + 14), 17);
    NSImage *badge = [NSImage imageWithSize:size flipped:NO drawingHandler:^BOOL(NSRect rect) {
        [[color colorWithAlphaComponent:.16] setFill];
        [[NSBezierPath bezierPathWithRoundedRect:rect xRadius:5 yRadius:5] fill];
        NSColor *ink = [color blendedColorWithFraction:.36 ofColor:NSColor.labelColor] ?: color;
        NSPoint p = NSMakePoint(round(NSMidX(rect) - label.size.width / 2),
                                round(NSMidY(rect) - label.size.height / 2));
        [text(label.string, font, ink) drawAtPoint:p];
        return YES;
    }];
    item.attributedTitle = columns(node, attachment(badge), nodeWidth);
}

// A single clock per attached header. Opening a submenu must not restart it,
// replace the menu delegate or disturb AppKit's highlighted item.
@interface JCMenuClock : NSObject
@property(nonatomic, weak) NSMenuItem *item;
@property(nonatomic, copy) NSString *status;
@property(nonatomic, strong) NSColor *color;
@property(nonatomic) NSTimeInterval epoch;
@property(nonatomic, strong) NSTimer *timer;
@end

@implementation JCMenuClock
- (void)refresh {
    NSFont *title = [NSFont systemFontOfSize:14 weight:NSFontWeightBold];
    NSFont *font = [NSFont systemFontOfSize:12 weight:NSFontWeightMedium];
    NSString *dot = @"●  ";
    NSMutableAttributedString *value = [text(dot, [NSFont systemFontOfSize:9], self.color) mutableCopy];
    [value appendAttributedString:text(self.status, font, NSColor.secondaryLabelColor)];
    if (self.epoch >= 0) {
        unsigned long long seconds = MAX(0, NSProcessInfo.processInfo.systemUptime - self.epoch);
        NSString *time = [NSString stringWithFormat:@"   %02llu:%02llu:%02llu",
                          seconds / 3600, seconds / 60 % 60, seconds % 60];
        NSFont *digits = [NSFont monospacedDigitSystemFontOfSize:12 weight:NSFontWeightMedium];
        [value appendAttributedString:text(time, digits, NSColor.secondaryLabelColor)];
    }
    NSAttributedString *line = fit(value, mainWidth - 82);
    self.item.attributedTitle = columns(text(@"JetClash", title, nil), line, mainWidth);
    self.item.accessibilityLabel = [@"JetClash, " stringByAppendingString:[value.string substringFromIndex:dot.length]];
    self.item.toolTip = line == value ? nil : self.item.accessibilityLabel;
}
- (void)start:(NSNotification *)notification {
    if (self.timer || notification.object != self.item.menu) return;
    [self refresh];
    __weak JCMenuClock *weakClock = self;
    self.timer = [NSTimer timerWithTimeInterval:1 repeats:YES block:^(__unused NSTimer *timer) {
        [weakClock refresh];
    }];
    [NSRunLoop.mainRunLoop addTimer:self.timer forMode:NSEventTrackingRunLoopMode];
}
- (void)stop:(NSNotification *)notification {
    [self.timer invalidate];
    self.timer = nil;
}
- (void)dealloc {
    [_timer invalidate];
    [NSNotificationCenter.defaultCenter removeObserver:self];
}
@end

void jc_menu_header(NSMenuItem *item, NSString *status, bool running, bool warning, double elapsed) {
    JCMenuClock *clock = [JCMenuClock new];
    clock.item = item;
    clock.status = status;
    clock.color = warning ? NSColor.systemOrangeColor : running ? NSColor.systemGreenColor : NSColor.systemGrayColor;
    clock.epoch = elapsed < 0 ? -1 : NSProcessInfo.processInfo.systemUptime - elapsed;
    [clock refresh];
    if (elapsed < 0 || !item.menu) return;
    static char key;
    objc_setAssociatedObject(item, &key, clock, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
    [center addObserver:clock selector:@selector(start:) name:NSMenuDidBeginTrackingNotification object:item.menu];
    [center addObserver:clock selector:@selector(stop:) name:NSMenuDidEndTrackingNotification object:item.menu];
}
