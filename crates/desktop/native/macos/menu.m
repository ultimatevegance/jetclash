// SPDX-License-Identifier: GPL-3.0-only
#import <AppKit/AppKit.h>
#import <objc/runtime.h>

// Keep AppKit's own menu cells, highlight tracking, check states and key events.
// Only the attributed titles occupy these widths; AppKit adds the gutters.
static const CGFloat mainWidth = 211, minNodeWidth = 122, maxNodeWidth = 192;

static char widthKey;
static CGFloat nodeWidth(NSMenu *menu) {
    return MAX(minNodeWidth, [objc_getAssociatedObject(menu, &widthKey) doubleValue]);
}

void jc_menu_reserve_node(NSMenu *menu, NSString *name) {
    CGFloat current = nodeWidth(menu);
    if (current >= maxNodeWidth) return;
    CGFloat width = ceil([name sizeWithAttributes:@{NSFontAttributeName:[NSFont menuFontOfSize:0]}].width) + 65;
    if (width > current)
        objc_setAssociatedObject(menu, &widthKey, @(MIN(maxNodeWidth, width)), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static NSAttributedString *text(NSString *value, NSFont *font, NSColor *color) {
    NSDictionary *attrs = color ? @{NSFontAttributeName: font, NSForegroundColorAttributeName: color}
                                : @{NSFontAttributeName: font};
    return [[NSAttributedString alloc] initWithString:value attributes:attrs];
}

// A template would tint the activity dot too. Split the small status icon
// once when it changes, then tint only the black mask in the menu bar's
// current drawing appearance. The app window may have a different theme.
static NSImage *adaptiveStatusIcon(NSImage *source) {
    NSData *data = source.TIFFRepresentation;
    if (!data) return source;
    NSBitmapImageRep *mask = [NSBitmapImageRep imageRepWithData:data];
    NSBitmapImageRep *badges = [NSBitmapImageRep imageRepWithData:data];
    if (!mask || !badges || mask.samplesPerPixel != 4 || !mask.hasAlpha) return source;
    NSUInteger clear[4] = {0}, pixel[4];
    for (NSInteger y = 0; y < mask.pixelsHigh; y++) {
        for (NSInteger x = 0; x < mask.pixelsWide; x++) {
            [mask getPixel:pixel atX:x y:y];
            BOOL colored = pixel[0] || pixel[1] || pixel[2];
            [(colored ? mask : badges) setPixel:clear atX:x y:y];
        }
    }
    NSImage *image = [NSImage imageWithSize:source.size flipped:NO drawingHandler:^BOOL(NSRect rect) {
        CGContextRef context = NSGraphicsContext.currentContext.CGContext;
        CGContextBeginTransparencyLayer(context, NULL);
        [mask drawInRect:rect];
        [NSColor.labelColor setFill];
        NSRectFillUsingOperation(rect, NSCompositingOperationSourceIn);
        CGContextEndTransparencyLayer(context);
        [badges drawInRect:rect fromRect:NSZeroRect operation:NSCompositingOperationSourceOver
                  fraction:1 respectFlipped:YES hints:nil];
        return YES;
    }];
    image.cacheMode = NSImageCacheNever;
    return image;
}

void jc_menu_bar_adapt(NSStatusItem *item) {
    NSStatusBarButton *button = item.button;
    if (button.image) button.image = adaptiveStatusIcon(button.image);
}

// Reserve just the widest caption in this language. Real font metrics matter
// for mixed scripts and proportional fonts. Keep spacing out of the label.
void jc_menu_bar_caption(NSMutableAttributedString *line, NSString *name, NSString *labels) {
    NSFont *font = [NSFont systemFontOfSize:12 weight:NSFontWeightSemibold];
    CGFloat width = 0;
    for (NSString *label in [labels componentsSeparatedByString:@"\n"])
        width = MAX(width, text(label, font, nil).size.width);
    // Isolate the translated name from both arrows in right-to-left locales.
    [line appendAttributedString:text([NSString stringWithFormat:@"\u200e \u2068%@\u2069", name], font, nil)];
    CGFloat pad = ceil(width) - text(name, font, nil).size.width;
    [line appendAttributedString:[[NSAttributedString alloc] initWithString:@" "
        attributes:@{NSFontAttributeName:font, NSKernAttributeName:@(pad)}]];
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

// Keep the trailing server number visible when multiple choices have
// identical prefixes. Trim only at composed character boundaries.
static NSAttributedString *fitNode(NSAttributedString *name, CGFloat limit) {
    if (name.size.width <= limit) return name;
    NSUInteger start = name.length;
    for (int i = 0; i < 4 && start; ++i) {
        start = [name.string rangeOfComposedCharacterSequenceAtIndex:start - 1].location;
    }
    NSAttributedString *tail = [name attributedSubstringFromRange:NSMakeRange(start, name.length - start)];
    if (start == 0 || tail.size.width > limit * .55) return fit(name, limit);
    NSMutableAttributedString *line = [fit(name, limit - tail.size.width) mutableCopy];
    [line appendAttributedString:tail];
    return line;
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

void jc_menu_pair(NSMenuItem *item, NSString *name, NSString *value) {
    NSAttributedString *left = text(name, [NSFont menuFontOfSize:0], nil);
    NSAttributedString *right = text(value, [NSFont systemFontOfSize:11.5], NSColor.secondaryLabelColor);
    item.attributedTitle = columns(left, fit(right, mainWidth * .63), mainWidth);
    item.accessibilityLabel = value.length ? [NSString stringWithFormat:@"%@, %@", name, value] : name;
    item.toolTip = value.length && item.attributedTitle.length < name.length + value.length + 1
        ? item.accessibilityLabel : nil;
}

void jc_menu_group(NSMenuItem *item, NSString *name, NSString *selection, NSString *reading) {
    NSAttributedString *label = text(name, [NSFont menuFontOfSize:0], nil);
    NSAttributedString *path = text(selection, [NSFont systemFontOfSize:11], NSColor.secondaryLabelColor);
    NSFont *digits = [NSFont monospacedDigitSystemFontOfSize:11 weight:NSFontWeightMedium];
    BOOL measured = ![reading isEqual:@"—"];
    NSAttributedString *ms = fit(text(measured ? [@"  " stringByAppendingString:reading] : @"",
                                      digits, NSColor.secondaryLabelColor), 66);
    CGFloat available = mainWidth - MIN(86, label.size.width) - ms.size.width - 10;
    NSMutableAttributedString *right = [fitNode(path, available) mutableCopy];
    [right appendAttributedString:ms];
    item.attributedTitle = columns(label, right, mainWidth);
    item.accessibilityLabel = [NSString stringWithFormat:@"%@, %@, %@", name, selection, reading];
    item.toolTip = path.size.width > available || label.size.width + right.size.width + 10 > mainWidth
        ? item.accessibilityLabel : nil;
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
                                       attachment(image), nodeWidth(item.menu));
    }
}

// Only the root posts tracking notifications. Submenus report actual opens
// through their delegate. No callback enters the GPUI view or changes AppKit's
// item hierarchy while the menu is being opened.
@interface JCMenuTracking : NSObject
@property(nonatomic) BOOL active;
@property(nonatomic) NSUInteger pending;
@property(nonatomic) NSTimeInterval opened;
@property(nonatomic, weak) NSMenuItem *header;
@property(nonatomic, copy) NSString *status;
@property(nonatomic) NSTimeInterval epoch;
@end

@implementation JCMenuTracking
- (void)begin:(NSNotification *)notification {
    self.active = YES;
    if (self.header) {
        unsigned long long seconds = MAX(0, NSProcessInfo.processInfo.systemUptime - self.epoch);
        self.header.toolTip = [NSString stringWithFormat:@"%@  %02llu:%02llu:%02llu",
                               self.status, seconds / 3600, seconds / 60 % 60, seconds % 60];
    }
    self.pending = 0;
}
- (void)end:(NSNotification *)notification {
    self.active = NO;
    self.pending = 0;
}
- (void)dealloc {
    [NSNotificationCenter.defaultCenter removeObserver:self];
}
@end

@interface JCGroupMenu : NSObject <NSMenuDelegate>
@property(nonatomic, weak) JCMenuTracking *tracking;
@property(nonatomic) NSUInteger identifier;
@end

@implementation JCGroupMenu
- (void)menuWillOpen:(NSMenu *)menu {
    self.tracking.opened = NSProcessInfo.processInfo.systemUptime;
    self.tracking.pending = self.identifier;
}
- (void)menuDidClose:(NSMenu *)menu {
    if (self.tracking.pending == self.identifier) self.tracking.pending = 0;
}
@end

static char trackingKey, groupKey;
void jc_menu_watch(NSMenu *root) {
    JCMenuTracking *tracking = [JCMenuTracking new];
    objc_setAssociatedObject(root, &trackingKey, tracking, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
    [center addObserver:tracking selector:@selector(begin:) name:NSMenuDidBeginTrackingNotification object:root];
    [center addObserver:tracking selector:@selector(end:) name:NSMenuDidEndTrackingNotification object:root];
}

void jc_menu_watch_group(NSMenu *root, NSMenu *menu, NSUInteger identifier) {
    // This is a proxy submenu only. The root retains its original delegate.
    JCGroupMenu *observer = [JCGroupMenu new];
    observer.tracking = objc_getAssociatedObject(root, &trackingKey);
    observer.identifier = identifier;
    objc_setAssociatedObject(menu, &groupKey, observer, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    menu.delegate = observer;
}

bool jc_menu_tracking(NSMenu *root) {
    JCMenuTracking *tracking = objc_getAssociatedObject(root, &trackingKey);
    return tracking.active;
}

NSUInteger jc_menu_take_preview(NSMenu *root) {
    JCMenuTracking *tracking = objc_getAssociatedObject(root, &trackingKey);
    // Ignore brief flyovers. A close cancels the request, including while
    // another measurement is still in flight.
    if (!tracking.active || !tracking.pending ||
        NSProcessInfo.processInfo.systemUptime - tracking.opened < 0.12) return 0;
    NSUInteger pending = tracking.pending;
    tracking.pending = 0;
    return pending;
}

void jc_menu_node(NSMenuItem *item, NSString *name, NSString *reading, int tone) {
    NSAttributedString *node = text(name, [NSFont menuFontOfSize:0], nil);
    NSFont *font = [NSFont monospacedDigitSystemFontOfSize:10.5 weight:NSFontWeightSemibold];
    CGFloat width = nodeWidth(item.menu);
    item.accessibilityLabel = [NSString stringWithFormat:@"%@, %@", name, reading];
    NSColor *color;
    switch (tone) {
        case 1: color = NSColor.systemGreenColor; break;
        case 2: color = NSColor.systemOrangeColor; break;
        case 3: color = NSColor.systemRedColor; break;
        default:
            item.toolTip = item.accessibilityLabel;
            item.attributedTitle = columns(fitNode(node, width - 25), text(tone == 4 ? @"…" : @"—", font,
                                                          NSColor.secondaryLabelColor), width);
            return;
    }
    NSAttributedString *label = fit(text(reading, font, color), 48);
    NSSize size = NSMakeSize(MAX(43, ceil(label.size.width) + 10), 15);
    CGFloat available = width - size.width - 10;
    item.toolTip = node.size.width > available || label.size.width < [reading sizeWithAttributes:
        @{NSFontAttributeName:font}].width ? item.accessibilityLabel : nil;
    NSImage *badge = [NSImage imageWithSize:size flipped:NO drawingHandler:^BOOL(NSRect rect) {
        [[color colorWithAlphaComponent:.18] setFill];
        [[NSBezierPath bezierPathWithRoundedRect:rect xRadius:7.5 yRadius:7.5] fill];
        NSColor *ink = [color blendedColorWithFraction:.22 ofColor:NSColor.labelColor] ?: color;
        NSPoint p = NSMakePoint(round(NSMidX(rect) - label.size.width / 2),
                                round(NSMidY(rect) - label.size.height / 2));
        [text(label.string, font, ink) drawAtPoint:p];
        return YES;
    }];
    item.attributedTitle = columns(fitNode(node, available), attachment(badge), width);
}

// Keep the dashboard command native. The right column identifies the route
// even when the user hid the proxy toggles. Uptime stays in the tooltip.
void jc_menu_header(NSMenuItem *item, NSString *name, NSString *status, NSString *detail, double elapsed) {
    NSAttributedString *left = text(name, [NSFont menuFontOfSize:0], nil);
    NSAttributedString *right = text(status, [NSFont systemFontOfSize:11.5], NSColor.secondaryLabelColor);
    // Never shorten both the command and a combined "System proxy + TUN"
    // state. Keep the full action accessible even when only the brand fits.
    if (left.size.width + right.size.width + 10 > mainWidth) {
        left = text(@"JetClash", [NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium], nil);
        right = text(status, [NSFont systemFontOfSize:11], NSColor.secondaryLabelColor);
    }
    CGFloat available = mainWidth - left.size.width - 10;
    right = [status hasSuffix:@"+ TUN"] ? fitNode(right, available) : fit(right, available);
    item.attributedTitle = columns(left, right, mainWidth);
    item.accessibilityLabel = [NSString stringWithFormat:@"%@, %@", name, status];
    item.toolTip = detail;
    if (elapsed < 0 || !item.menu) return;
    JCMenuTracking *tracking = objc_getAssociatedObject(item.menu, &trackingKey);
    tracking.epoch = NSProcessInfo.processInfo.systemUptime - elapsed;
    tracking.header = item;
    tracking.status = detail;
}
