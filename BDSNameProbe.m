//
//  BDSNameProbe.m  —  只记存放名字（剪贴板名、App Group 组名、钥匙串条目名）
//
//  版本：1.6
//  目标：com.baidu.BaiduMobileInfo
//  不读剪贴板内容，不读钥匙串里的值，不读登录记录。
//  上号过程中持续记名字；点「名字」时再把极速还能看见的整体列一遍。
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <WebKit/WebKit.h>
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
static NSString *const kNPVersion = @"1.6";

static os_unfair_lock g_npLock = OS_UNFAIR_LOCK_INIT;
static NSMutableArray<NSString *> *g_npLines = nil;
static NSMutableSet<NSString *> *g_npSeen = nil;
static NSMutableSet<NSString *> *g_npSuites = nil;
static NSMutableSet<NSString *> *g_npGroups = nil;
static NSMutableSet<NSString *> *g_npUbiquity = nil;
static NSMutableArray<NSString *> *g_npInv = nil;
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

static NSString *NPKeep(NSString *text) {
    if (![text isKindOfClass:NSString.class] || text.length == 0) return nil;
    if (text.length <= 200) return text;
    return [NSString stringWithFormat:@"%@…len=%lu", [text substringToIndex:200], (unsigned long)text.length];
}

static void NPInvReset(void) {
    os_unfair_lock_lock(&g_npLock);
    g_npInv = [NSMutableArray array];
    os_unfair_lock_unlock(&g_npLock);
}

static void NPInv(NSString *line) {
    if (line.length == 0) return;
    os_unfair_lock_lock(&g_npLock);
    if (!g_npInv) g_npInv = [NSMutableArray array];
    if (g_npInv.count >= 8000 || [g_npInv containsObject:line]) {
        os_unfair_lock_unlock(&g_npLock);
        return;
    }
    [g_npInv addObject:line];
    os_unfair_lock_unlock(&g_npLock);
}

static void NPRememberUbiquity(NSString *name) {
    if (name.length == 0) return;
    os_unfair_lock_lock(&g_npLock);
    if (!g_npUbiquity) g_npUbiquity = [NSMutableSet set];
    [g_npUbiquity addObject:name];
    os_unfair_lock_unlock(&g_npLock);
}

static void NPRememberSuite(NSString *name) {
    if (name.length == 0) return;
    os_unfair_lock_lock(&g_npLock);
    if (!g_npSuites) g_npSuites = [NSMutableSet set];
    [g_npSuites addObject:name];
    os_unfair_lock_unlock(&g_npLock);
}

static void NPRememberGroup(NSString *name) {
    if (name.length == 0) return;
    os_unfair_lock_lock(&g_npLock);
    if (!g_npGroups) g_npGroups = [NSMutableSet set];
    [g_npGroups addObject:name];
    os_unfair_lock_unlock(&g_npLock);
}

static void NPNote(NSString *line) {
    if (line.length == 0) return;
    os_unfair_lock_lock(&g_npLock);
    if (!g_npLines) {
        g_npLines = [NSMutableArray array];
        g_npSeen = [NSMutableSet set];
    }
    if (g_npLines.count >= 4000) {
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

static NSString *NPBoardName(id pb) {
    if ([pb respondsToSelector:@selector(name)]) {
        NSString *name = [pb name];
        if ([name isKindOfClass:NSString.class] && name.length) return name;
    }
    return @"(系统)";
}

static void np_setItems(id self, SEL _cmd, id items) {
    NSUInteger n = [items isKindOfClass:NSArray.class] ? [(NSArray *)items count] : 0;
    NPNote([NSString stringWithFormat:@"剪贴板写入 name=%@ 条目=%lu", NPBoardName(self), (unsigned long)n]);
    NPVoidIdIMP orig = (NPVoidIdIMP)NPFind(self, _cmd);
    if (orig) orig(self, _cmd, items);
}

static void np_setString(id self, SEL _cmd, id text) {
    NPNote([NSString stringWithFormat:@"剪贴板写入 name=%@ 类型=string", NPBoardName(self)]);
    NPVoidIdIMP orig = (NPVoidIdIMP)NPFind(self, _cmd);
    if (orig) orig(self, _cmd, text);
}

typedef void (*NPVoidIdIdIMP)(id, SEL, id, id);
static void np_setTyped(id self, SEL _cmd, id data, id type) {
    (void)data;
    NSString *shown = [type isKindOfClass:NSString.class] ? NPKeep((NSString *)type) : @"-";
    NPNote([NSString stringWithFormat:@"剪贴板写入 name=%@ 类型=%@", NPBoardName(self), shown ?: @"-"]);
    NPVoidIdIdIMP orig = (NPVoidIdIdIMP)NPFind(self, _cmd);
    if (orig) orig(self, _cmd, data, type);
}

static NSURL *np_ubiquity(id self, SEL _cmd, id ident) {
    NSString *shown = [ident isKindOfClass:NSString.class] ? (NSString *)ident : @"(默认)";
    NPNote([NSString stringWithFormat:@"iCloud容器=%@", NPKeep(shown) ?: shown]);
    NPRememberUbiquity(shown);
    NPURLIMP orig = (NPURLIMP)NPFind(self, _cmd);
    return orig ? orig(self, _cmd, ident) : nil;
}

static NSURL *np_groupURL(id self, SEL _cmd, id ident) {
    NSString *shown = [ident isKindOfClass:NSString.class] ? NPShort((NSString *)ident) : nil;
    if (shown) {
        NPNote([NSString stringWithFormat:@"AppGroup组名=%@", shown]);
        NPRememberGroup((NSString *)ident);
    }
    NPURLIMP orig = (NPURLIMP)NPFind(self, _cmd);
    return orig ? orig(self, _cmd, ident) : nil;
}

static id np_suite(id self, SEL _cmd, id name) {
    NSString *shown = [name isKindOfClass:NSString.class] ? NPShort((NSString *)name) : nil;
    if (shown) {
        NPNote([NSString stringWithFormat:@"UserDefaults套名=%@", shown]);
        NPRememberSuite((NSString *)name);
    }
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
    if ([value isKindOfClass:NSString.class]) NPRememberGroup((NSString *)value);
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
            if (class_getInstanceMethod(pb, @selector(setItems:)))
                NPHookInstance(pb, @selector(setItems:), (IMP)np_setItems);
            if (class_getInstanceMethod(pb, @selector(setString:)))
                NPHookInstance(pb, @selector(setString:), (IMP)np_setString);
            if (class_getInstanceMethod(pb, @selector(setData:forPasteboardType:)))
                NPHookInstance(pb, @selector(setData:forPasteboardType:), (IMP)np_setTyped);
            if (class_getInstanceMethod(pb, @selector(setValue:forPasteboardType:)))
                NPHookInstance(pb, @selector(setValue:forPasteboardType:), (IMP)np_setTyped);
            g_npPasteboardHooked = YES;
            NPNote(@"已挂上 剪贴板名");
        }
    }
    if (!g_npGroupHooked) {
        Class fm = objc_getClass("NSFileManager");
        SEL sel = @selector(containerURLForSecurityApplicationGroupIdentifier:);
        if (fm && class_getInstanceMethod(fm, sel)) {
            NPHookInstance(fm, sel, (IMP)np_groupURL);
            SEL ubi = @selector(URLForUbiquityContainerIdentifier:);
            if (class_getInstanceMethod(fm, ubi))
                NPHookInstance(fm, ubi, (IMP)np_ubiquity);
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

static NSString *NPAttrStr(NSDictionary *attrs, CFStringRef key) {
    id value = attrs[(__bridge id)key];
    if ([value isKindOfClass:NSString.class]) return NPKeep((NSString *)value);
    if ([value isKindOfClass:NSData.class]) {
        return [NSString stringWithFormat:@"(data len=%lu)", (unsigned long)[(NSData *)value length]];
    }
    return nil;
}

static void NPInventoryKeychain(void) {
    NPInv(@"======== 整体盘点·钥匙串 ========");
    if (!g_npOrigCopy) {
        NPInv(@"钥匙串盘点=钩子还没装上");
        return;
    }
    NSArray *classes = @[
        @[@"通用密码", (__bridge id)kSecClassGenericPassword],
        @[@"网络密码", (__bridge id)kSecClassInternetPassword],
        @[@"密钥", (__bridge id)kSecClassKey],
        @[@"证书", (__bridge id)kSecClassCertificate],
        @[@"身份", (__bridge id)kSecClassIdentity],
    ];
    int total = 0;
    for (NSArray *pair in classes) {
        NSString *tag = pair[0];
        id cls = pair[1];
        NSDictionary *query = @{
            (__bridge id)kSecClass: cls,
            (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitAll,
            (__bridge id)kSecReturnAttributes: @YES,
            (__bridge id)kSecReturnData: @NO,
            (__bridge id)kSecAttrSynchronizable: (__bridge id)kSecAttrSynchronizableAny
        };
        CFTypeRef result = NULL;
        OSStatus st = g_npOrigCopy((__bridge CFDictionaryRef)query, &result);
        if (st == errSecItemNotFound) {
            NPInv([NSString stringWithFormat:@"钥匙串盘点 %@ 条数=0", tag]);
            continue;
        }
        if (st != errSecSuccess || !result) {
            NPInv([NSString stringWithFormat:@"钥匙串盘点 %@ 状态=%d", tag, (int)st]);
            if (result) CFRelease(result);
            continue;
        }
        NSArray *items = nil;
        if (CFGetTypeID(result) == CFArrayGetTypeID()) {
            items = (__bridge NSArray *)result;
        } else if (CFGetTypeID(result) == CFDictionaryGetTypeID()) {
            items = @[ (__bridge NSDictionary *)result ];
        }
        int count = 0;
        for (id item in items) {
            if (![item isKindOfClass:NSDictionary.class]) continue;
            NSDictionary *attrs = (NSDictionary *)item;
            NSString *service = NPAttrStr(attrs, kSecAttrService) ?: @"-";
            NSString *account = NPAttrStr(attrs, kSecAttrAccount) ?: @"-";
            NSString *group = NPAttrStr(attrs, kSecAttrAccessGroup) ?: @"-";
            NSString *server = NPAttrStr(attrs, kSecAttrServer);
            NSString *label = NPAttrStr(attrs, kSecAttrLabel);
            NSMutableString *line = [NSMutableString stringWithFormat:
                @"钥匙串现有 %@ service=%@ account=%@ group=%@", tag, service, account, group];
            if (server.length) [line appendFormat:@" server=%@", server];
            if (label.length) [line appendFormat:@" label=%@", label];
            NPInv(line);
            count++;
            total++;
            if (count >= 400) {
                NPInv([NSString stringWithFormat:@"钥匙串盘点 %@ 已截断", tag]);
                break;
            }
        }
        NPInv([NSString stringWithFormat:@"钥匙串盘点 %@ 条数=%d", tag, count]);
        CFRelease(result);
    }
    NPInv([NSString stringWithFormat:@"钥匙串盘点 合计=%d", total]);
}

static void NPInventoryPasteboards(void) {
    NPInv(@"======== 整体盘点·剪贴板 ========");
    Class PB = objc_getClass("UIPasteboard");
    SEL getSel = @selector(pasteboardWithName:create:);
    if (!PB || ![PB respondsToSelector:getSel]) {
        NPInv(@"剪贴板盘点=接口还不可用");
        return;
    }
    NPIdIdBOOLIMP getPB = (NPIdIdBOOLIMP)NPFind(PB, getSel);
    if (!getPB) getPB = (NPIdIdBOOLIMP)[PB methodForSelector:getSel];
    NSMutableArray *names = [NSMutableArray array];
    for (int i = 0; i < 100; i++) {
        [names addObject:[NSString stringWithFormat:@"org.OpenUDID.slot.%d", i]];
    }
    [names addObject:@"com.baidu.mtj.pasteboard.cuid.name"];
    os_unfair_lock_lock(&g_npLock);
    NSArray *live = [g_npLines copy] ?: @[];
    os_unfair_lock_unlock(&g_npLock);
    for (NSString *line in live) {
        if (![line hasPrefix:@"剪贴板名="] && ![line hasPrefix:@"剪贴板写入 name="]) continue;
        NSString *name = nil;
        if ([line hasPrefix:@"剪贴板名="]) name = [line substringFromIndex:5];
        else {
            NSRange r = [line rangeOfString:@" name="];
            if (r.location == NSNotFound) continue;
            name = [line substringFromIndex:r.location + r.length];
            NSRange cut = [name rangeOfString:@" "];
            if (cut.location != NSNotFound) name = [name substringToIndex:cut.location];
        }
        if (name.length && ![name isEqualToString:@"(系统)"] && ![names containsObject:name])
            [names addObject:name];
    }
    int had = 0, missing = 0;
    for (NSString *name in names) {
        @try {
            UIPasteboard *pb = getPB ? (UIPasteboard *)getPB(PB, getSel, name, NO) : nil;
            if (!pb) { missing++; continue; }
            NSUInteger n = 0;
            @try { n = pb.numberOfItems; } @catch (NSException *e) {}
            if (n == 0) continue;
            NSArray *types = nil;
            @try { types = [pb pasteboardTypes]; } @catch (NSException *e) {}
            NSMutableArray *typeNames = [NSMutableArray array];
            for (id t in types) {
                if ([t isKindOfClass:NSString.class]) [typeNames addObject:(NSString *)t];
                if (typeNames.count >= 6) break;
            }
            NPInv([NSString stringWithFormat:@"剪贴板现有 %@ 条目=%lu 类型=%@",
                   name, (unsigned long)n,
                   typeNames.count ? [typeNames componentsJoinedByString:@","] : @"-"]);
            had++;
        } @catch (NSException *e) {
            NPInv([NSString stringWithFormat:@"剪贴板现有 %@ 异常=%@", name, e.name ?: @""]);
        }
    }
    NPInv([NSString stringWithFormat:@"剪贴板盘点 有内容=%d 空或不存在=%d 查了=%lu",
           had, missing, (unsigned long)names.count]);
}

static BOOL NPIsAppleSuite(NSString *name) {
    return [name hasPrefix:@"com.apple."] ||
           [name hasPrefix:@"/var/mobile/Library/Preferences/com.apple."];
}

static void NPInventoryOneSuite(NSString *name) {
    if (name.length == 0) return;
    if (NPIsAppleSuite(name)) {
        NPInv([NSString stringWithFormat:@"套件跳过苹果套=%@", name]);
        return;
    }
    NSUserDefaults *suite = nil;
    @try {
        suite = [[NSUserDefaults alloc] initWithSuiteName:name];
    } @catch (NSException *e) {
        NPInv([NSString stringWithFormat:@"套件 %@ 打开异常=%@", name, e.name ?: @""]);
        return;
    }
    if (!suite) {
        NPInv([NSString stringWithFormat:@"套件 %@ 打不开", name]);
        return;
    }
    NSDictionary *dict = nil;
    @try { dict = suite.dictionaryRepresentation; } @catch (NSException *e) {}
    if (![dict isKindOfClass:NSDictionary.class]) {
        NPInv([NSString stringWithFormat:@"套件 %@ 键数=0", name]);
        return;
    }
    NSArray *keys = [[dict allKeys] sortedArrayUsingSelector:@selector(compare:)];
    int logged = 0;
    for (id key in keys) {
        if (![key isKindOfClass:NSString.class]) continue;
        NPInv([NSString stringWithFormat:@"套件键 %@ = %@", name, NPKeep((NSString *)key) ?: (NSString *)key]);
        logged++;
        if (logged >= 400) {
            NPInv([NSString stringWithFormat:@"套件 %@ 键已截断", name]);
            break;
        }
    }
    NPInv([NSString stringWithFormat:@"套件 %@ 键数=%d 总键=%lu",
           name, logged, (unsigned long)keys.count]);
}

static void NPInventorySuites(void) {
    NPInv(@"======== 整体盘点·套件键 ========");
    NSMutableSet *names = [NSMutableSet setWithArray:@[
        @"group.com.baidu.BaiduMobileInfo",
        @"Pyramid2_0",
        @"com.baidu.ABTest",
        @"BBANightMode",
        @"com.baidu.services.sessionmanager",
        @"com.baidu.BBASchemeDispatcher",
        @"IM_UserDefaults",
        @"BPPushUploadUserDefaults",
        @"com.baidu.GrowthSystemWealthVideoTalos.SharedStorage.GlobalSharedValues",
        kNPBundle
    ]];
    os_unfair_lock_lock(&g_npLock);
    if (g_npSuites.count) [names unionSet:g_npSuites];
    os_unfair_lock_unlock(&g_npLock);
    NSArray *sorted = [[names allObjects] sortedArrayUsingSelector:@selector(compare:)];
    for (NSString *name in sorted) NPInventoryOneSuite(name);
    NSUserDefaults *std = NSUserDefaults.standardUserDefaults;
    NSDictionary *dict = std.dictionaryRepresentation;
    int logged = 0;
    for (id key in [[dict allKeys] sortedArrayUsingSelector:@selector(compare:)]) {
        if (![key isKindOfClass:NSString.class]) continue;
        NSString *k = (NSString *)key;
        if ([k hasPrefix:@"Apple"] || [k hasPrefix:@"NS"] || [k hasPrefix:@"PK"] ||
            [k hasPrefix:@"com.apple."] || [k hasPrefix:@"WebKit"]) continue;
        NPInv([NSString stringWithFormat:@"标准套件键=%@", NPKeep(k) ?: k]);
        logged++;
        if (logged >= 400) {
            NPInv(@"标准套件 键已截断");
            break;
        }
    }
    NPInv([NSString stringWithFormat:@"标准套件 键数=%d", logged]);
}

static void NPListFiles(NSString *tag, NSURL *url, int cap) {
    if (!url) {
        NPInv([NSString stringWithFormat:@"%@ 路径=(空)", tag]);
        return;
    }
    NPInv([NSString stringWithFormat:@"%@ 根=%@", tag, NPKeep(url.path) ?: @"(路径过长)"]);
    NSDirectoryEnumerator *en = [NSFileManager.defaultManager enumeratorAtURL:url
                                                   includingPropertiesForKeys:@[NSURLIsDirectoryKey]
                                                                      options:0
                                                                 errorHandler:^BOOL(NSURL *errURL, NSError *error) {
        (void)errURL; (void)error; return YES;
    }];
    int files = 0;
    for (NSURL *item in en) {
        NSNumber *isDir = nil;
        [item getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
        if (isDir.boolValue) continue;
        NSString *rel = [item.path stringByReplacingOccurrencesOfString:url.path withString:@""];
        if ([rel hasPrefix:@"/"]) rel = [rel substringFromIndex:1];
        NPInv([NSString stringWithFormat:@"%@ 文件=%@", tag, NPKeep(rel) ?: @"(过长)"]);
        files++;
        if (files >= cap) {
            NPInv([NSString stringWithFormat:@"%@ 文件已截断", tag]);
            break;
        }
    }
    NPInv([NSString stringWithFormat:@"%@ 文件数=%d", tag, files]);
}

static void NPInventoryAppGroups(void) {
    NPInv(@"======== 整体盘点·AppGroup文件 ========");
    NSMutableSet *names = [NSMutableSet setWithObject:@"group.com.baidu.BaiduMobileInfo"];
    os_unfair_lock_lock(&g_npLock);
    if (g_npGroups.count) [names unionSet:g_npGroups];
    os_unfair_lock_unlock(&g_npLock);
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *name in [[names allObjects] sortedArrayUsingSelector:@selector(compare:)]) {
        NSURL *url = nil;
        @try {
            url = [fm containerURLForSecurityApplicationGroupIdentifier:name];
        } @catch (NSException *e) {}
        if (!url) {
            NPInv([NSString stringWithFormat:@"AppGroup %@ 路径=(空)", name]);
            continue;
        }
        NPListFiles([NSString stringWithFormat:@"AppGroup %@", name], url, 400);
    }
}

static void NPInventoryUbiquitous(void) {
    NPInv(@"======== 整体盘点·iCloud键值 ========");
    NSDictionary *dict = nil;
    @try {
        dict = NSUbiquitousKeyValueStore.defaultStore.dictionaryRepresentation;
    } @catch (NSException *e) {
        NPInv([NSString stringWithFormat:@"iCloud键值 异常=%@", e.name ?: @""]);
        return;
    }
    if (![dict isKindOfClass:NSDictionary.class] || dict.count == 0) {
        NPInv(@"iCloud键值 键数=0");
        return;
    }
    int logged = 0;
    for (id key in [[dict allKeys] sortedArrayUsingSelector:@selector(compare:)]) {
        if (![key isKindOfClass:NSString.class]) continue;
        NPInv([NSString stringWithFormat:@"iCloud键=%@", NPKeep((NSString *)key) ?: key]);
        logged++;
        if (logged >= 200) break;
    }
    NPInv([NSString stringWithFormat:@"iCloud键值 键数=%d", logged]);
}

static void NPInventoryUbiquityFiles(void) {
    NPInv(@"======== 整体盘点·iCloud容器文件 ========");
    os_unfair_lock_lock(&g_npLock);
    NSArray *ids = [g_npUbiquity.allObjects copy] ?: @[];
    os_unfair_lock_unlock(&g_npLock);
    if (ids.count == 0) {
        NPInv(@"iCloud容器 本次未打开");
        return;
    }
    NSFileManager *fm = NSFileManager.defaultManager;
    SEL sel = @selector(URLForUbiquityContainerIdentifier:);
    NPURLIMP orig = (NPURLIMP)NPFind(fm, sel);
    if (!orig) {
        NPInv(@"iCloud容器 原方法不在");
        return;
    }
    for (NSString *ident in ids) {
        id arg = [ident isEqualToString:@"(默认)"] ? nil : ident;
        NSURL *url = nil;
        @try { url = orig(fm, sel, arg); } @catch (NSException *e) {}
        NPListFiles([NSString stringWithFormat:@"iCloud容器 %@", ident], url, 200);
    }
}

static void NPInventoryCookies(void) {
    NPInv(@"======== 整体盘点·Cookie ========");
    NSHTTPCookieStorage *store = NSHTTPCookieStorage.sharedHTTPCookieStorage;
    NSArray *cookies = store.cookies ?: @[];
    int logged = 0;
    for (NSHTTPCookie *cookie in cookies) {
        if (![cookie isKindOfClass:NSHTTPCookie.class]) continue;
        NPInv([NSString stringWithFormat:@"Cookie名=%@ 域=%@",
               NPKeep(cookie.name) ?: @"-", NPKeep(cookie.domain) ?: @"-"]);
        logged++;
        if (logged >= 300) {
            NPInv(@"Cookie 已截断");
            break;
        }
    }
    NPInv([NSString stringWithFormat:@"Cookie 条数=%d", logged]);
}

static void NPInventoryWebsiteBlocking(void) {
    NPInv(@"======== 整体盘点·网站数据 ========");
    WKWebsiteDataStore *store = WKWebsiteDataStore.defaultDataStore;
    NSSet *types = [NSSet setWithArray:@[
        WKWebsiteDataTypeCookies,
        WKWebsiteDataTypeDiskCache,
        WKWebsiteDataTypeMemoryCache,
        WKWebsiteDataTypeLocalStorage,
        WKWebsiteDataTypeSessionStorage,
        WKWebsiteDataTypeIndexedDBDatabases,
        WKWebsiteDataTypeWebSQLDatabases
    ]];
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block int logged = 0;
    [store fetchDataRecordsOfTypes:types completionHandler:^(NSArray<WKWebsiteDataRecord *> *records) {
        for (WKWebsiteDataRecord *rec in records) {
            for (NSString *type in rec.dataTypes) {
                NPInv([NSString stringWithFormat:@"网站数据 类型=%@ 域=%@",
                       type ?: @"-", NPKeep(rec.displayName) ?: @"-"]);
                logged++;
                if (logged >= 300) break;
            }
            if (logged >= 300) break;
        }
        NPInv([NSString stringWithFormat:@"网站数据 条数=%d", logged]);
        dispatch_semaphore_signal(sem);
    }];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 4 * NSEC_PER_SEC)) != 0) {
        NPInv(@"网站数据=超时");
    }
}

static void NPInventoryAll(void) {
    NPInventoryKeychain();
    NPInventoryPasteboards();
    NPInventorySuites();
    NPInventoryAppGroups();
    NPInventoryUbiquitous();
    NPInventoryUbiquityFiles();
    NPInventoryCookies();
    NPInv(@"======== 整体盘点结束 ========");
}

static NSString *NPReport(void) {
    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"BDSNameProbe %@\n", kNPVersion];
    [out appendString:@"只记名字，不记内容。\n"];
    [out appendString:@"上号过程中的读写名字在前；点导出时的整体盘点在后。\n"];
    [out appendString:@"钥匙串 / 剪贴板 / 套件键 / AppGroup文件 / iCloud / Cookie名和域 / 网站数据。\n\n"];
    os_unfair_lock_lock(&g_npLock);
    NSArray *lines = [g_npLines copy] ?: @[];
    NSArray *inv = [g_npInv copy] ?: @[];
    os_unfair_lock_unlock(&g_npLock);
    if (lines.count == 0) [out appendString:@"(上号过程中还没有记到名字。)\n"];
    for (NSString *line in lines) [out appendFormat:@"%@\n", line];
    [out appendString:@"\n"];
    if (inv.count == 0) [out appendString:@"(点导出时没有盘点结果。)\n"];
    for (NSString *line in inv) [out appendFormat:@"%@\n", line];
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
- (void)finishShare {
    NPInventoryAll();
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

- (void)tap {
    NPInstallObjC();
    NPListLoaded();
    NPInvReset();
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NPInventoryWebsiteBlocking();
        dispatch_async(dispatch_get_main_queue(), ^{
            [self finishShare];
        });
    });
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
