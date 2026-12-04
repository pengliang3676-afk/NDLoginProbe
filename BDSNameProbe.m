//
//  BDSNameProbe.m  —  只记存放名字（剪贴板名、App Group 组名、钥匙串条目名）
//
//  版本：1.0
//  目标：com.baidu.BaiduMobileInfo
//  不读剪贴板内容，不读钥匙串里的值，不读登录记录。
//  打开极速后进一次登录页，再点「名字」把文本发出来。
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <mach/mach.h>
#import <os/lock.h>
#import <unistd.h>
#import <string.h>
#import <stdlib.h>

static NSString *const kNPBundle = @"com.baidu.BaiduMobileInfo";
static NSString *const kNPVersion = @"1.4";

static os_unfair_lock g_npLock = OS_UNFAIR_LOCK_INIT;
static NSMutableArray<NSString *> *g_npLines = nil;
static NSMutableSet<NSString *> *g_npSeen = nil;
static __thread int g_npZidDepth = 0;
static __thread int g_npSsdkDepth = 0;
static int g_npRebindFailures = 0;
static kern_return_t g_npLastRebindFailure = KERN_SUCCESS;
static BOOL g_npSecHooked = NO;

static OSStatus (*g_npOrigCopy)(CFDictionaryRef, CFTypeRef *) = NULL;
static OSStatus (*g_npOrigAdd)(CFDictionaryRef, CFTypeRef *) = NULL;
static OSStatus (*g_npOrigUpdate)(CFDictionaryRef, CFDictionaryRef) = NULL;

static void NPNote(NSString *line);

#pragma mark - fishhook

#ifdef __LP64__
typedef struct mach_header_64 np_mach_header_t;
typedef struct segment_command_64 np_segment_command_t;
typedef struct section_64 np_section_t;
typedef struct nlist_64 np_nlist_t;
#define NP_LC_SEGMENT LC_SEGMENT_64
#else
typedef struct mach_header np_mach_header_t;
typedef struct segment_command np_segment_command_t;
typedef struct section np_section_t;
typedef struct nlist np_nlist_t;
#define NP_LC_SEGMENT LC_SEGMENT
#endif

#ifndef SEG_DATA_CONST
#define SEG_DATA_CONST "__DATA_CONST"
#endif

struct np_rebinding {
    const char *name;
    void *replacement;
    void **replaced;
};

struct np_rebindings_entry {
    struct np_rebinding *rebindings;
    size_t rebindings_nel;
    struct np_rebindings_entry *next;
};

static struct np_rebindings_entry *g_npRebindings = NULL;

static vm_address_t np_page_mask(void) {
    vm_size_t page = vm_page_size;
    if (page == 0) {
        long sysPage = sysconf(_SC_PAGESIZE);
        page = sysPage > 0 ? (vm_size_t)sysPage : 16384;
    }
    return (vm_address_t)(page - 1);
}

static int np_prepend_rebindings(struct np_rebindings_entry **head,
                                 struct np_rebinding rebindings[],
                                 size_t nel) {
    struct np_rebindings_entry *entry =
        (struct np_rebindings_entry *)malloc(sizeof(struct np_rebindings_entry));
    if (!entry) return -1;
    entry->rebindings = (struct np_rebinding *)malloc(sizeof(struct np_rebinding) * nel);
    if (!entry->rebindings) { free(entry); return -1; }
    memcpy(entry->rebindings, rebindings, sizeof(struct np_rebinding) * nel);
    entry->rebindings_nel = nel;
    entry->next = *head;
    *head = entry;
    return 0;
}

static void np_perform_rebinding(struct np_rebindings_entry *rebindings,
                                 np_section_t *section,
                                 intptr_t slide,
                                 np_nlist_t *symtab,
                                 uint32_t nsyms,
                                 char *strtab,
                                 uint32_t *indirect_symtab,
                                 uint32_t nindirectsyms) {
    uint32_t *indices = indirect_symtab + section->reserved1;
    void **bindings = (void **)((uintptr_t)slide + section->addr);
    uint32_t pointer_count = (uint32_t)(section->size / sizeof(void *));
    if (section->reserved1 >= nindirectsyms ||
        pointer_count > nindirectsyms - section->reserved1) {
        return;
    }
    int protected_region = 0;
    for (uint32_t i = 0; i < pointer_count; i++) {
        uint32_t symtab_index = indices[i];
        if (symtab_index == INDIRECT_SYMBOL_ABS || symtab_index == INDIRECT_SYMBOL_LOCAL ||
            symtab_index == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) {
            continue;
        }
        if (symtab_index >= nsyms) continue;
        char *symbol_name = strtab + symtab[symtab_index].n_un.n_strx;
        if (!symbol_name[0] || !symbol_name[1]) continue;
        struct np_rebindings_entry *cur = rebindings;
        while (cur) {
            for (size_t j = 0; j < cur->rebindings_nel; j++) {
                if (strcmp(&symbol_name[1], cur->rebindings[j].name) != 0) continue;
                if (!protected_region) {
                    vm_address_t page_mask = np_page_mask();
                    vm_address_t page_start = (vm_address_t)bindings & ~page_mask;
                    vm_address_t page_end = ((vm_address_t)bindings + (vm_size_t)section->size + page_mask) & ~page_mask;
                    kern_return_t vr = vm_protect(mach_task_self(), page_start,
                                                  (vm_size_t)(page_end - page_start), NO,
                                                  VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
                    if (vr != KERN_SUCCESS) {
                        g_npRebindFailures++;
                        g_npLastRebindFailure = vr;
                        return;
                    }
                    protected_region = 1;
                }
                if (cur->rebindings[j].replaced != NULL &&
                    *(cur->rebindings[j].replaced) == NULL &&
                    bindings[i] != cur->rebindings[j].replacement) {
                    *(cur->rebindings[j].replaced) = bindings[i];
                }
                bindings[i] = cur->rebindings[j].replacement;
                goto np_next_pointer;
            }
            cur = cur->next;
        }
    np_next_pointer:;
    }
}

static void np_rebind_image(struct np_rebindings_entry *rebindings,
                            const struct mach_header *header,
                            intptr_t slide) {
    if (header->magic != MH_MAGIC_64 && header->magic != MH_MAGIC) return;
    np_segment_command_t *seg = NULL;
    np_segment_command_t *linkedit = NULL;
    struct symtab_command *symtab_cmd = NULL;
    struct dysymtab_command *dysymtab_cmd = NULL;
    uintptr_t cur = (uintptr_t)header + sizeof(np_mach_header_t);
    for (uint32_t i = 0; i < header->ncmds; i++, cur += seg->cmdsize) {
        seg = (np_segment_command_t *)cur;
        if (seg->cmd == NP_LC_SEGMENT) {
            if (strcmp(seg->segname, SEG_LINKEDIT) == 0) linkedit = seg;
        } else if (seg->cmd == LC_SYMTAB) {
            symtab_cmd = (struct symtab_command *)seg;
        } else if (seg->cmd == LC_DYSYMTAB) {
            dysymtab_cmd = (struct dysymtab_command *)seg;
        }
    }
    if (!symtab_cmd || !dysymtab_cmd || !linkedit) return;
    if (dysymtab_cmd->nindirectsyms == 0) { g_npRebindFailures++; return; }
    uintptr_t linkedit_base = (uintptr_t)slide + linkedit->vmaddr - linkedit->fileoff;
    np_nlist_t *symtab = (np_nlist_t *)(linkedit_base + symtab_cmd->symoff);
    char *strtab = (char *)(linkedit_base + symtab_cmd->stroff);
    uint32_t *indirect = (uint32_t *)(linkedit_base + dysymtab_cmd->indirectsymoff);
    cur = (uintptr_t)header + sizeof(np_mach_header_t);
    for (uint32_t i = 0; i < header->ncmds; i++, cur += seg->cmdsize) {
        seg = (np_segment_command_t *)cur;
        if (seg->cmd != NP_LC_SEGMENT) continue;
        if (strcmp(seg->segname, SEG_DATA) != 0 && strcmp(seg->segname, SEG_DATA_CONST) != 0) continue;
        for (uint32_t j = 0; j < seg->nsects; j++) {
            np_section_t *sect = (np_section_t *)(cur + sizeof(np_segment_command_t)) + j;
            uint8_t sect_type = sect->flags & SECTION_TYPE;
            if (sect_type == S_LAZY_SYMBOL_POINTERS || sect_type == S_NON_LAZY_SYMBOL_POINTERS) {
                np_perform_rebinding(rebindings, sect, slide, symtab, symtab_cmd->nsyms,
                                     strtab, indirect, dysymtab_cmd->nindirectsyms);
            }
        }
    }
}

static void np_rebind_cb(const struct mach_header *mh, intptr_t slide) {
    np_rebind_image(g_npRebindings, mh, slide);
}

static int np_rebind_symbols(struct np_rebinding rebindings[], size_t nel) {
    int retval = np_prepend_rebindings(&g_npRebindings, rebindings, nel);
    if (retval < 0) return retval;
    if (g_npRebindings->next == NULL) {
        _dyld_register_func_for_add_image(np_rebind_cb);
    } else {
        uint32_t count = _dyld_image_count();
        for (uint32_t i = 0; i < count; i++) {
            np_rebind_image(g_npRebindings, _dyld_get_image_header(i), _dyld_get_image_vmaddr_slide(i));
        }
    }
    return retval;
}

#pragma mark - log

static NSString *NPShort(NSString *text) {
    if (![text isKindOfClass:NSString.class] || text.length == 0) return nil;
    if (text.length > 120) return [NSString stringWithFormat:@"(过长 len=%lu)", (unsigned long)text.length];
    return text;
}

static void NPNote(NSString *line) {
    if (line.length == 0) return;
    os_unfair_lock_lock(&g_npLock);
    if (!g_npLines) {
        g_npLines = [NSMutableArray array];
        g_npSeen = [NSMutableSet set];
    }
    if (g_npLines.count >= 600) {
        os_unfair_lock_unlock(&g_npLock);
        return;
    }
    if ([g_npSeen containsObject:line]) {
        os_unfair_lock_unlock(&g_npLock);
        return;
    }
    [g_npSeen addObject:line];
    [g_npLines addObject:line];
    os_unfair_lock_unlock(&g_npLock);
}

static NSString *NPQueryPiece(CFDictionaryRef query, CFStringRef key) {
    if (!query || CFGetTypeID(query) != CFDictionaryGetTypeID()) return nil;
    CFTypeRef value = CFDictionaryGetValue(query, key);
    if (!value) return nil;
    CFTypeID kind = CFGetTypeID(value);
    if (kind == CFStringGetTypeID()) return NPShort((__bridge NSString *)value);
    if (kind == CFDataGetTypeID()) {
        return [NSString stringWithFormat:@"(data len=%ld)", (long)CFDataGetLength((CFDataRef)value)];
    }
    return @"(非字符串)";
}

static void NPLogQuery(NSString *op, CFDictionaryRef query) {
    NSString *service = NPQueryPiece(query, kSecAttrService);
    NSString *account = NPQueryPiece(query, kSecAttrAccount);
    NSString *group = NPQueryPiece(query, kSecAttrAccessGroup);
    if (!service && !account && !group) return;
    NSMutableString *mark = [NSMutableString string];
    if (g_npZidDepth > 0) [mark appendString:@" ★zid调用期间"];
    if (g_npSsdkDepth > 0) [mark appendString:@" ★ssdk调用期间"];
    if ([service containsString:@"iOSSSDK"] || [service containsString:@"SASDKUUID"]) {
        [mark appendString:@" ★ssdk条目"];
    }
    NPNote([NSString stringWithFormat:@"钥匙串%@ service=%@ account=%@ group=%@%@",
            op, service ?: @"-", account ?: @"-", group ?: @"-", mark]);
}

static OSStatus np_copy(CFDictionaryRef query, CFTypeRef *result) {
    NPLogQuery(@"Copy", query);
    return g_npOrigCopy ? g_npOrigCopy(query, result) : errSecUnimplemented;
}

static OSStatus np_add(CFDictionaryRef query, CFTypeRef *result) {
    NPLogQuery(@"Add", query);
    return g_npOrigAdd ? g_npOrigAdd(query, result) : errSecUnimplemented;
}

static OSStatus np_update(CFDictionaryRef query, CFDictionaryRef attrs) {
    NPLogQuery(@"Update", query);
    return g_npOrigUpdate ? g_npOrigUpdate(query, attrs) : errSecUnimplemented;
}

static void NPInstallSecItem(void) {
    g_npOrigCopy = (OSStatus (*)(CFDictionaryRef, CFTypeRef *))dlsym(RTLD_NEXT, "SecItemCopyMatching");
    g_npOrigAdd = (OSStatus (*)(CFDictionaryRef, CFTypeRef *))dlsym(RTLD_NEXT, "SecItemAdd");
    g_npOrigUpdate = (OSStatus (*)(CFDictionaryRef, CFDictionaryRef))dlsym(RTLD_NEXT, "SecItemUpdate");
    if (!g_npOrigCopy) g_npOrigCopy = (OSStatus (*)(CFDictionaryRef, CFTypeRef *))dlsym(RTLD_DEFAULT, "SecItemCopyMatching");
    if (!g_npOrigAdd) g_npOrigAdd = (OSStatus (*)(CFDictionaryRef, CFTypeRef *))dlsym(RTLD_DEFAULT, "SecItemAdd");
    if (!g_npOrigUpdate) g_npOrigUpdate = (OSStatus (*)(CFDictionaryRef, CFDictionaryRef))dlsym(RTLD_DEFAULT, "SecItemUpdate");
    void *replacedCopy = NULL;
    void *replacedAdd = NULL;
    void *replacedUpdate = NULL;
    struct np_rebinding binds[] = {
        {"SecItemCopyMatching", (void *)np_copy, &replacedCopy},
        {"SecItemAdd", (void *)np_add, &replacedAdd},
        {"SecItemUpdate", (void *)np_update, &replacedUpdate},
    };
    int rc = np_rebind_symbols(binds, sizeof(binds) / sizeof(binds[0]));
    if (replacedCopy) g_npOrigCopy = (OSStatus (*)(CFDictionaryRef, CFTypeRef *))replacedCopy;
    if (replacedAdd) g_npOrigAdd = (OSStatus (*)(CFDictionaryRef, CFTypeRef *))replacedAdd;
    if (replacedUpdate) g_npOrigUpdate = (OSStatus (*)(CFDictionaryRef, CFDictionaryRef))replacedUpdate;
    g_npSecHooked = (rc == 0);
    NPNote([NSString stringWithFormat:@"钥匙串钩子 安装=%@ 失败次数=%d 最后错误=%d",
            g_npSecHooked ? @"是" : @"否", g_npRebindFailures, (int)g_npLastRebindFailure]);
}

#pragma mark - objc

typedef void (*NPVoidIMP)(id, SEL);
typedef id (*NPIdIMP)(id, SEL);
typedef void (*NPVoidIdIMP)(id, SEL, id);
typedef id (*NPIdIdIMP)(id, SEL, id);
typedef id (*NPIdIdBOOLIMP)(id, SEL, id, BOOL);
typedef NSURL *(*NPURLIMP)(id, SEL, id);
typedef id (*NPIdLongIMP)(id, SEL, long long);

static os_unfair_lock g_npOrigLock = OS_UNFAIR_LOCK_INIT;
static NSMutableDictionary<NSString *, NSValue *> *g_npOrigs = nil;

static NSString *NPOrigKey(Class cls, SEL sel) {
    return [NSString stringWithFormat:@"%s-%s", class_getName(cls), sel_getName(sel)];
}

static void NPSave(Class cls, SEL sel, IMP orig) {
    if (!cls || !orig) return;
    os_unfair_lock_lock(&g_npOrigLock);
    if (!g_npOrigs) g_npOrigs = [NSMutableDictionary dictionary];
    g_npOrigs[NPOrigKey(cls, sel)] = [NSValue valueWithPointer:(void *)orig];
    os_unfair_lock_unlock(&g_npOrigLock);
}

static IMP NPFind(id self, SEL sel) {
    Class cls = object_isClass(self) ? (Class)self : [self class];
    os_unfair_lock_lock(&g_npOrigLock);
    IMP found = NULL;
    while (cls && g_npOrigs) {
        NSValue *value = g_npOrigs[NPOrigKey(cls, sel)];
        if (value) { found = (IMP)[value pointerValue]; break; }
        cls = class_getSuperclass(cls);
    }
    os_unfair_lock_unlock(&g_npOrigLock);
    return found;
}

static IMP NPSwizzle(Class cls, SEL sel, IMP next) {
    Method method = class_getInstanceMethod(cls, sel);
    if (!method) return NULL;
    return method_setImplementation(method, next);
}

static id np_pasteboard(id self, SEL _cmd, id name, BOOL create) {
    NSString *shown = [name isKindOfClass:NSString.class] ? NPShort((NSString *)name) : nil;
    if (shown) NPNote([NSString stringWithFormat:@"剪贴板名=%@", shown]);
    NPIdIdBOOLIMP orig = (NPIdIdBOOLIMP)NPFind(self, _cmd);
    return orig ? orig(self, _cmd, name, create) : nil;
}

static NSURL *np_groupURL(id self, SEL _cmd, id ident) {
    NSString *shown = [ident isKindOfClass:NSString.class] ? NPShort((NSString *)ident) : nil;
    if (shown) NPNote([NSString stringWithFormat:@"AppGroup组名=%@", shown]);
    NPURLIMP orig = (NPURLIMP)NPFind(self, _cmd);
    return orig ? orig(self, _cmd, ident) : nil;
}

static id np_suite(id self, SEL _cmd, id name) {
    NSString *shown = [name isKindOfClass:NSString.class] ? NPShort((NSString *)name) : nil;
    if (shown) NPNote([NSString stringWithFormat:@"UserDefaults套名=%@", shown]);
    NPIdIdIMP orig = (NPIdIdIMP)NPFind(self, _cmd);
    return orig ? orig(self, _cmd, name) : nil;
}

static void np_keychainArg(id self, SEL _cmd, id value) {
    NSString *shown = [value isKindOfClass:NSString.class] ? NPShort((NSString *)value) : nil;
    if (shown) {
        NPNote([NSString stringWithFormat:@"钥匙串对象 %@ %@=%@%@",
                NSStringFromClass([self class]), NSStringFromSelector(_cmd), shown,
                g_npZidDepth > 0 ? @" ★zid调用期间" : @""]);
    }
    NPVoidIdIMP orig = (NPVoidIdIMP)NPFind(self, _cmd);
    if (orig) orig(self, _cmd, value);
}

static id np_groupKey(id self, SEL _cmd, id key) {
    NSString *shown = [key isKindOfClass:NSString.class] ? NPShort((NSString *)key) : nil;
    if (shown) NPNote([NSString stringWithFormat:@"AppGroup键=%@", shown]);
    NPIdIdIMP orig = (NPIdIdIMP)NPFind(self, _cmd);
    return orig ? orig(self, _cmd, key) : nil;
}

static id np_appGroupID(id self, SEL _cmd) {
    NPIdIMP orig = (NPIdIMP)NPFind(self, _cmd);
    id value = orig ? orig(self, _cmd) : nil;
    NSString *shown = [value isKindOfClass:NSString.class] ? NPShort((NSString *)value) : nil;
    NPNote([NSString stringWithFormat:@"SAPILoginShareService.appGroupID=%@", shown ?: @"(空)"]);
    return value;
}

static id np_pbArg(id self, SEL _cmd, id pb) {
    NSString *who = object_isClass(self) ? NSStringFromClass((Class)self) : NSStringFromClass([self class]);
    if ([pb respondsToSelector:@selector(name)]) {
        NSString *shown = NPShort([pb name]);
        if (shown) NPNote([NSString stringWithFormat:@"%@ 读到剪贴板名=%@", who, shown]);
    }
    NPIdIdIMP orig = (NPIdIdIMP)NPFind(self, _cmd);
    return orig ? orig(self, _cmd, pb) : nil;
}

static id np_zid0(id self, SEL _cmd) {
    g_npZidDepth++;
    NPIdIMP orig = (NPIdIMP)NPFind(self, _cmd);
    id value = orig ? orig(self, _cmd) : nil;
    g_npZidDepth--;
    NSString *who = object_isClass(self) ? NSStringFromClass((Class)self) : NSStringFromClass([self class]);
    NPNote([NSString stringWithFormat:@"调用了 %@ %@", who, NSStringFromSelector(_cmd)]);
    return value;
}

static id np_zid1(id self, SEL _cmd, id arg) {
    g_npZidDepth++;
    NPIdIdIMP orig = (NPIdIdIMP)NPFind(self, _cmd);
    id value = orig ? orig(self, _cmd, arg) : nil;
    g_npZidDepth--;
    NPNote([NSString stringWithFormat:@"调用了 %@ %@",
            object_isClass(self) ? NSStringFromClass((Class)self) : NSStringFromClass([self class]),
            NSStringFromSelector(_cmd)]);
    return value;
}

static id np_zidEvent(id self, SEL _cmd, long long event) {
    g_npZidDepth++;
    NPIdLongIMP orig = (NPIdLongIMP)NPFind(self, _cmd);
    id value = orig ? orig(self, _cmd, event) : nil;
    g_npZidDepth--;
    NPNote(@"调用了 SAPIMainManager zidForEvent:");
    return value;
}

static void np_ssdkVoid(id self, SEL _cmd) {
    g_npSsdkDepth++;
    NPVoidIMP orig = (NPVoidIMP)NPFind(self, _cmd);
    if (orig) orig(self, _cmd);
    g_npSsdkDepth--;
    NPNote([NSString stringWithFormat:@"调用了 SAPIMainManager %@", NSStringFromSelector(_cmd)]);
}

static void np_ssdkBlock(id self, SEL _cmd, id block) {
    g_npSsdkDepth++;
    typedef void (*NPBlockIMP)(id, SEL, id);
    NPBlockIMP orig = (NPBlockIMP)NPFind(self, _cmd);
    if (orig) orig(self, _cmd, block);
    g_npSsdkDepth--;
    NPNote(@"调用了 SAPIMainManager startSSDKEngineWithCompletion:");
}

static id np_ssdkEvent(id self, SEL _cmd, long long event) {
    g_npSsdkDepth++;
    NPIdLongIMP orig = (NPIdLongIMP)NPFind(self, _cmd);
    id value = orig ? orig(self, _cmd, event) : nil;
    g_npSsdkDepth--;
    NPNote(@"调用了 SAPIMainManager activeSSDKWithEventID:");
    return value;
}

static void NPHookClassMethod(Class exposed, SEL sel, IMP next) {
    if (!exposed) return;
    IMP orig = NPSwizzle(object_getClass(exposed), sel, next);
    NPSave(exposed, sel, orig);
}

static void NPHookInstance(Class cls, SEL sel, IMP next) {
    if (!cls) return;
    IMP orig = NPSwizzle(cls, sel, next);
    NPSave(cls, sel, orig);
}

static BOOL g_npPasteboardHooked = NO;
static BOOL g_npGroupHooked = NO;
static BOOL g_npSuiteHooked = NO;
static BOOL g_npMobHooked = NO;
static BOOL g_npVoiceHooked = NO;
static BOOL g_npMobCalled = NO;
static BOOL g_npVoiceCalled = NO;
static BOOL g_npAdTried = NO;
static BOOL g_npShareHooked = NO;
static BOOL g_npZidHooked = NO;
static BOOL g_npKCHooked = NO;

static void NPTouchValue(Class cls, NSString *label, BOOL *done) {
    if (!cls || !done || *done) return;
    SEL sel = @selector(value);
    Method method = class_getClassMethod(cls, sel);
    if (!method) return;
    typedef id (*NPValueIMP)(id, SEL);
    NPValueIMP fn = (NPValueIMP)method_getImplementation(method);
    if (!fn) return;
    *done = YES;
    @try {
        id value = fn(cls, sel);
        (void)value;
    } @catch (NSException *e) {
        NPNote([NSString stringWithFormat:@"主动调用 %@ value 异常 %@", label, e.name ?: @""]);
        return;
    }
    NPNote([NSString stringWithFormat:@"主动调用了 %@ value", label]);
}

static void NPTryBaiduUniqueID(void);

static void NPInstallObjC(void) {
    if (!g_npPasteboardHooked) {
        Class pb = objc_getClass("UIPasteboard");
        SEL sel = @selector(pasteboardWithName:create:);
        if (pb && class_getClassMethod(pb, sel)) {
            NPHookClassMethod(pb, sel, (IMP)np_pasteboard);
            g_npPasteboardHooked = YES;
            NPNote(@"已挂上 剪贴板名");
        }
    }
    if (!g_npGroupHooked) {
        Class fm = objc_getClass("NSFileManager");
        SEL sel = @selector(containerURLForSecurityApplicationGroupIdentifier:);
        if (fm && class_getInstanceMethod(fm, sel)) {
            NPHookInstance(fm, sel, (IMP)np_groupURL);
            g_npGroupHooked = YES;
            NPNote(@"已挂上 AppGroup组名");
        }
    }
    if (!g_npSuiteHooked) {
        Class ud = objc_getClass("NSUserDefaults");
        SEL sel = @selector(initWithSuiteName:);
        if (ud && class_getInstanceMethod(ud, sel)) {
            NPHookInstance(ud, sel, (IMP)np_suite);
            g_npSuiteHooked = YES;
            NPNote(@"已挂上 UserDefaults套名");
        }
    }
    if (!g_npMobHooked) {
        Class cls = objc_getClass("BaiduMobUniqueID");
        SEL sel = @selector(_getDictFromPasteboard:);
        if (cls && class_getClassMethod(cls, sel)) {
            NPHookClassMethod(cls, sel, (IMP)np_pbArg);
            g_npMobHooked = YES;
            NPNote(@"已挂上 BaiduMobUniqueID");
        } else if (cls) {
            g_npMobHooked = YES;
            NPNote(@"BaiduMobUniqueID 在，但没有剪贴板读取方法");
        }
    }
    if (!g_npVoiceHooked) {
        Class cls = objc_getClass("BDS_TTSBDSBaiduIdentity");
        SEL sel = @selector(_getDictFromPasteboard:);
        if (cls && class_getClassMethod(cls, sel)) {
            NPHookClassMethod(cls, sel, (IMP)np_pbArg);
            g_npVoiceHooked = YES;
            NPNote(@"已挂上 BDS_TTSBDSBaiduIdentity");
        }
    }
    if (!g_npShareHooked) {
        Class cls = objc_getClass("SAPILoginShareService");
        BOOL any = NO;
        if (cls && class_getInstanceMethod(cls, @selector(appGroupID))) {
            NPHookInstance(cls, @selector(appGroupID), (IMP)np_appGroupID);
            any = YES;
        }
        if (cls && class_getInstanceMethod(cls, @selector(readInfoFromGroupDefaults:))) {
            NPHookInstance(cls, @selector(readInfoFromGroupDefaults:), (IMP)np_groupKey);
            any = YES;
        }
        if (any) {
            g_npShareHooked = YES;
            NPNote(@"已挂上 SAPILoginShareService");
        }
    }
    if (!g_npZidHooked) {
        Class helper = objc_getClass("SAPIDeviceInfoHelper");
        BOOL any = NO;
        if (helper && class_getClassMethod(helper, @selector(ssdkZID))) {
            NPHookClassMethod(helper, @selector(ssdkZID), (IMP)np_zid0);
            any = YES;
        }
        if (helper && class_getClassMethod(helper, @selector(zid))) {
            NPHookClassMethod(helper, @selector(zid), (IMP)np_zid0);
            any = YES;
        }
        if (helper && class_getClassMethod(helper, @selector(pisDeviceInfoStringWithZID:))) {
            NPHookClassMethod(helper, @selector(pisDeviceInfoStringWithZID:), (IMP)np_zid1);
            any = YES;
        }
        Class main = objc_getClass("SAPIMainManager");
        if (main && class_getInstanceMethod(main, @selector(zidForEvent:))) {
            NPHookInstance(main, @selector(zidForEvent:), (IMP)np_zidEvent);
            any = YES;
        }
        if (main && class_getInstanceMethod(main, @selector(checkSSDKArgument))) {
            NPHookInstance(main, @selector(checkSSDKArgument), (IMP)np_ssdkVoid);
            any = YES;
        }
        if (main && class_getInstanceMethod(main, @selector(startSSDKEngineWithCompletion:))) {
            NPHookInstance(main, @selector(startSSDKEngineWithCompletion:), (IMP)np_ssdkBlock);
            any = YES;
        }
        if (main && class_getInstanceMethod(main, @selector(activeSSDKWithEventID:))) {
            NPHookInstance(main, @selector(activeSSDKWithEventID:), (IMP)np_ssdkEvent);
            any = YES;
        }
        if (any) {
            g_npZidHooked = YES;
            NPNote(@"已挂上 ssdkZID");
        }
    }
    if (!g_npKCHooked) {
        Class q = objc_getClass("SAPIKeychainQuery");
        BOOL any = NO;
        SEL sels[] = {
            @selector(setService:), @selector(setAccount:), @selector(setAccessGroup:),
            @selector(setLabel:)
        };
        for (int i = 0; i < 4; i++) {
            if (q && class_getInstanceMethod(q, sels[i])) {
                NPHookInstance(q, sels[i], (IMP)np_keychainArg);
                any = YES;
            }
        }
        Class cuidQ = objc_getClass("SAPICUIDKeychainQuery");
        for (int i = 0; i < 4; i++) {
            if (cuidQ && class_getInstanceMethod(cuidQ, sels[i])) {
                NPHookInstance(cuidQ, sels[i], (IMP)np_keychainArg);
                any = YES;
            }
        }
        if (any) {
            g_npKCHooked = YES;
            NPNote(@"已挂上 钥匙串对象名字");
        }
    }
    NPTouchValue(objc_getClass("BaiduMobUniqueID"), @"BaiduMobUniqueID", &g_npMobCalled);
    if (g_npVoiceHooked) NPTouchValue(objc_getClass("BDS_TTSBDSBaiduIdentity"), @"BDS_TTSBDSBaiduIdentity", &g_npVoiceCalled);
    NPTryBaiduUniqueID();
}

static BOOL NPNoArgID(const char *types) {
    return types && strcmp(types, "@16@0:8") == 0;
}

static BOOL NPAdSelector(const char *name) {
    if (!name || strncmp(name, "set", 3) == 0) return NO;
    return strstr(name, "value") || strstr(name, "Value") || strstr(name, "pasteboard") ||
           strstr(name, "Pasteboard") || strstr(name, "unique") || strstr(name, "Unique") ||
           strstr(name, "cuid") || strstr(name, "Cuid");
}

static void NPTryBaiduUniqueID(void) {
    if (g_npAdTried) return;
    Class cls = objc_getClass("BaiduUniqueID");
    if (!cls) return;
    g_npAdTried = YES;
    SEL pb = @selector(_getDictFromPasteboard:);
    if (class_getClassMethod(cls, pb)) {
        NPHookClassMethod(cls, pb, (IMP)np_pbArg);
        NPNote(@"已挂上 BaiduUniqueID");
    }
    unsigned int count = 0;
    Method *methods = class_copyMethodList(object_getClass(cls), &count);
    int listed = 0;
    int called = 0;
    for (unsigned int i = 0; methods && i < count; i++) {
        SEL sel = method_getName(methods[i]);
        const char *name = sel_getName(sel);
        const char *types = method_getTypeEncoding(methods[i]);
        if (!NPAdSelector(name)) continue;
        if (listed < 40) {
            NPNote([NSString stringWithFormat:@"BaiduUniqueID 方法=+%s", name]);
            listed++;
        }
        if (!NPNoArgID(types) || called >= 6) continue;
        typedef id (*NPValueIMP)(id, SEL);
        NPValueIMP fn = (NPValueIMP)method_getImplementation(methods[i]);
        if (!fn) continue;
        @try {
            id value = fn(cls, sel);
            (void)value;
        } @catch (NSException *e) {
            NPNote([NSString stringWithFormat:@"主动调用 BaiduUniqueID +%s 异常 %@", name, e.name ?: @""]);
            continue;
        }
        NPNote([NSString stringWithFormat:@"主动调用了 BaiduUniqueID +%s", name]);
        called++;
    }
    free(methods);
    if (listed == 0) NPNote(@"BaiduUniqueID 没有剪贴板或 value 方法");
}

static BOOL g_npListed = NO;

static void NPListLoaded(void) {
    if (g_npListed) return;
    g_npListed = YES;
    Class mob = objc_getClass("BaiduMobUniqueID");
    NPNote([NSString stringWithFormat:@"BaiduMobUniqueID 类=%@", mob ? @"在" : @"不在"]);
    unsigned int count = 0;
    Class *classes = objc_copyClassList(&count);
    int logged = 0;
    for (unsigned int i = 0; classes && i < count && logged < 60; i++) {
        const char *name = class_getName(classes[i]);
        if (!name) continue;
        if (!strstr(name, "Unique") && !strstr(name, "Pasteboard") && !strstr(name, "pasteboard")) continue;
        NPNote([NSString stringWithFormat:@"类在进程里=%s", name]);
        logged++;
    }
    free(classes);
    uint32_t images = _dyld_image_count();
    int imgs = 0;
    for (uint32_t i = 0; i < images && imgs < 30; i++) {
        const char *path = _dyld_get_image_name(i);
        if (!path) continue;
        if (!strstr(path, "BaiduMob") && !strstr(path, "MobAd") && !strstr(path, "mtj") &&
            !strstr(path, "MTJ") && !strstr(path, "Unique")) continue;
        NSString *shown = [NSString stringWithUTF8String:path] ?: @"";
        if (shown.length > 140) shown = [shown substringFromIndex:shown.length - 140];
        NPNote([NSString stringWithFormat:@"模块=%@", shown]);
        imgs++;
    }
}

static NSString *NPReport(void) {
    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"BDSNameProbe %@\n", kNPVersion];
    [out appendString:@"只记名字，不记内容。\n"];
    [out appendString:@"剪贴板名 / AppGroup组名 / UserDefaults套名 / 钥匙串 service account group。\n"];
    [out appendString:@"带 ★zid调用期间 的，是读 zid 那一下碰到的名字。带 ★ssdk调用期间 或 ★ssdk条目 的，是安全模块的钥匙串名字。\n\n"];
    os_unfair_lock_lock(&g_npLock);
    NSArray *lines = [g_npLines copy] ?: @[];
    os_unfair_lock_unlock(&g_npLock);
    if (lines.count == 0) [out appendString:@"(还没有记到名字。进一次登录页再导出。)\n"];
    for (NSString *line in lines) [out appendFormat:@"%@\n", line];
    return out;
}

#pragma mark - ui

static UIWindow *g_npWin;
static UIButton *g_npBtn;

@interface NPPassWin : UIWindow
@end
@implementation NPPassWin
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    return (hit == self || hit == self.rootViewController.view) ? nil : hit;
}
@end

static UIViewController *NPTop(void) {
    UIWindow *key = nil;
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class]) continue;
        for (UIWindow *window in ((UIWindowScene *)scene).windows) {
            if (window.isKeyWindow) { key = window; break; }
        }
        if (key) break;
    }
    if (!key) key = UIApplication.sharedApplication.windows.firstObject;
    UIViewController *vc = key.rootViewController;
    while (vc.presentedViewController) vc = vc.presentedViewController;
    return vc;
}

static UIWindowScene *NPScene(void) {
    UIWindowScene *any = nil;
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class]) continue;
        if (!any) any = (UIWindowScene *)scene;
        if (scene.activationState == UISceneActivationStateForegroundActive) return (UIWindowScene *)scene;
    }
    return any;
}

@interface NPTap : NSObject
@end
@implementation NPTap
- (void)tap {
    NPInstallObjC();
    NPListLoaded();
    NSString *report = NPReport();
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *name = [NSString stringWithFormat:@"BDSNameProbe_%@.txt",
                      @((NSInteger)[[NSDate date] timeIntervalSince1970])];
    NSString *path = [docs stringByAppendingPathComponent:name];
    NSError *err = nil;
    [report writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&err];
    if (err || !path) {
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"导出失败"
                                                                       message:err.localizedDescription ?: @"没写上"
                                                                preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleCancel handler:nil]];
        [NPTop() presentViewController:alert animated:YES completion:nil];
        return;
    }
    UIActivityViewController *sheet = [[UIActivityViewController alloc]
        initWithActivityItems:@[[NSURL fileURLWithPath:path], report] applicationActivities:nil];
    UIViewController *top = NPTop();
    if (UIDevice.currentDevice.userInterfaceIdiom == UIUserInterfaceIdiomPad) {
        sheet.popoverPresentationController.sourceView = g_npBtn ?: top.view;
        sheet.popoverPresentationController.sourceRect = g_npBtn ? g_npBtn.bounds : CGRectMake(0, 0, 1, 1);
    }
    [top presentViewController:sheet animated:YES completion:nil];
}
@end
static NPTap *g_npTap;

static void NPFloat(void) {
    if (g_npWin) { g_npWin.hidden = NO; return; }
    if (!g_npTap) g_npTap = [NPTap new];
    UIWindowScene *scene = NPScene();
    CGRect screen = scene ? scene.coordinateSpace.bounds : UIScreen.mainScreen.bounds;
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.frame = CGRectMake(screen.size.width - 64, screen.size.height * 0.42, 56, 56);
    button.layer.cornerRadius = 28;
    button.backgroundColor = [UIColor colorWithRed:0.10 green:0.45 blue:0.30 alpha:0.92];
    button.titleLabel.font = [UIFont boldSystemFontOfSize:13];
    [button setTitle:@"名字" forState:UIControlStateNormal];
    [button setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    [button addTarget:g_npTap action:@selector(tap) forControlEvents:UIControlEventTouchUpInside];
    g_npBtn = button;
    NPPassWin *window = scene ? [[NPPassWin alloc] initWithWindowScene:scene]
                              : [[NPPassWin alloc] initWithFrame:screen];
    window.frame = screen;
    window.windowLevel = UIWindowLevelStatusBar + 48;
    window.backgroundColor = UIColor.clearColor;
    UIViewController *vc = [UIViewController new];
    vc.view.backgroundColor = UIColor.clearColor;
    [vc.view addSubview:button];
    window.rootViewController = vc;
    window.hidden = NO;
    g_npWin = window;
}

__attribute__((constructor))
static void np_start(void) {
    NSString *bid = NSBundle.mainBundle.bundleIdentifier ?: @"";
    if (![bid isEqualToString:kNPBundle]) return;
    NSString *exe = NSBundle.mainBundle.executablePath ?: @"";
    if ([exe containsString:@".appex"] || [exe containsString:@"/PlugIns/"]) return;
    NPInstallSecItem();
    NPInstallObjC();
    dispatch_async(dispatch_get_main_queue(), ^{
        for (int i = 1; i <= 40; i++) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(i * 3 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ NPInstallObjC(); });
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ NPFloat(); });
        [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                          object:nil queue:NSOperationQueue.mainQueue
                                                      usingBlock:^(__unused NSNotification *note) { NPFloat(); }];
    });
}
