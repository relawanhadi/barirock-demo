// Stage 4 probe (read-only): shows which bytes of the input components change per control.
// Same interface as before: installProbe() from enable(), removeProbe() from disable().
#include <android/log.h>
#include <elf.h>
#include <link.h>
#include <pl/memory/Hook.hpp>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>

#define LOG(...) __android_log_print(ANDROID_LOG_INFO, "BotProbe", __VA_ARGS__)

// Used by the assembly below, so they need C names.
extern "C" {
__attribute__((visibility("hidden"), used)) void* gBotTickPlayer = nullptr;
__attribute__((visibility("hidden"), used)) uint32_t gBotCalls = 0;
__attribute__((visibility("hidden"), used)) uintptr_t gBotPlayerVtable = 0;
__attribute__((visibility("hidden"), used)) void* gBotMethodOriginal = nullptr;
}

namespace {
constexpr char kBuildId[] = "fe42af0577971740c92ff18cd32978ef4287d824";
constexpr uintptr_t kUpdateOffset = 0x8ffd838;
constexpr uintptr_t kMethodOffset = 0xfc2700c;      // local player vtable entry +0x5b8
constexpr uintptr_t kPlayerVtableOffset = 0x13bc81f0;
constexpr uint8_t kUpdatePrologue[] = {0xff, 0x43, 0x02, 0xd1, 0xfd, 0x7b, 0x05, 0xa9,
                                       0xf7, 0x33, 0x00, 0xf9, 0xf6, 0x57, 0x07, 0xa9};
constexpr uint8_t kMethodPrologue[] = {0xff, 0x83, 0x02, 0xd1, 0xfd, 0x7b, 0x06, 0xa9,
                                       0xf7, 0x3b, 0x00, 0xf9, 0xf6, 0x57, 0x08, 0xa9};

// If x0 is the local player, remembers it. Touches only x16, x17 and the flags, so the
// original receives its arguments unchanged.
__attribute__((naked)) void methodDetour() {
    asm volatile(
        "ldr  x16, [x0]\n"
        "adrp x17, gBotPlayerVtable\n"
        "ldr  x17, [x17, :lo12:gBotPlayerVtable]\n"
        "cmp  x16, x17\n"
        "b.ne 1f\n"
        "adrp x16, gBotTickPlayer\n"
        "str  x0, [x16, :lo12:gBotTickPlayer]\n"
        "adrp x16, gBotCalls\n"
        "ldr  w17, [x16, :lo12:gBotCalls]\n"
        "add  w17, w17, #1\n"
        "str  w17, [x16, :lo12:gBotCalls]\n"
        "1:\n"
        "adrp x16, gBotMethodOriginal\n"
        "ldr  x16, [x16, :lo12:gBotMethodOriginal]\n"
        "br   x16\n");
}

uintptr_t gGameStart = 0, gGameEnd = 0;
uintptr_t gPlayer = 0;

using UpdateFn = void (*)(void*);
UpdateFn gUpdateOriginal = nullptr;
void* gUpdateTarget = nullptr;
void* gMethodTarget = nullptr;

// Reads our own memory without crashing on a bad or stale pointer.
bool safeRead(uintptr_t address, void* out, size_t size) {
    address &= 0x00ffffffffffffffULL;  // drop Android's pointer tag
    iovec local{out, size};
    iovec remote{reinterpret_cast<void*>(address), size};
    return syscall(SYS_process_vm_readv, getpid(), &local, 1, &remote, 1, 0) ==
           static_cast<long>(size);
}

uintptr_t untag(uintptr_t p) { return p & 0x00ffffffffffffffULL; }
bool inGame(uintptr_t p) { return untag(p) >= gGameStart && untag(p) < gGameEnd; }

// True if the address looks like an Actor. Fills position/previous/velocity and category.
bool readActor(uintptr_t actor, float (&v)[9], uint32_t& category) {
    uintptr_t vtable = 0, method = 0, state = 0;
    if (!safeRead(actor, &vtable, 8) || !inGame(vtable)) return false;
    if (!safeRead(vtable + 0x5b8, &method, 8) || !inGame(method)) return false;
    if (!safeRead(actor + 0x230, &state, 8) || !safeRead(state, v, sizeof(v))) return false;
    if (!safeRead(actor + 0x228, &category, 4)) return false;
    for (float f : v) if (!std::isfinite(f)) return false;
    if (std::fabs(v[0]) < 0.01f && std::fabs(v[2]) < 0.01f) return false;
    if (std::fabs(v[0]) > 3e7f || std::fabs(v[2]) > 3e7f || v[1] < -200.0f || v[1] > 2000.0f) return false;
    return std::hypot(v[0] - v[3], v[2] - v[5]) < 10.0f;
}

template <class T>
bool readAt(uintptr_t address, T& out) { return safeRead(address, &out, sizeof(T)); }

// Address of the actor's component with this name hash, or 0. Same walk as the game's own lookup.
// Sets index to the component's position in its page; only index 0 gives a known address.
uintptr_t findComponent(uintptr_t actor, uint32_t hash, uint32_t& index) {
    uintptr_t registry = 0, begin = 0, end = 0, entries = 0, pool = 0;
    uint32_t id = 0;
    if (!readAt(actor + 0x10, registry) || !readAt(actor + 0x18, id) || !readAt(registry + 0x38, begin) ||
        !readAt(registry + 0x40, end) || !readAt(registry + 0x50, entries) || end <= begin)
        return 0;
    const uint32_t buckets = static_cast<uint32_t>((end - begin) / 8);
    int64_t next = -1;
    if (!readAt(begin + ((buckets - 1) & hash) * 8, next)) return 0;
    for (int hops = 0; next != -1 && hops < 4096; ++hops) {
        const uintptr_t entry = entries + next * 0x20;
        uint32_t key = 0;
        if (!readAt(entry, next) || !readAt(entry + 8, key)) return 0;
        if (key != hash) continue;
        if (!readAt(entry + 0x10, pool)) return 0;
        break;
    }
    uintptr_t sparseBegin = 0, sparseEnd = 0, sparsePage = 0, packed = 0, page = 0;
    if (!pool || !readAt(pool + 8, sparseBegin) || !readAt(pool + 0x10, sparseEnd)) return 0;
    const uint32_t slot = (id >> 11) & 0x7f;
    if (slot >= (sparseEnd - sparseBegin) / 8 || !readAt(sparseBegin + slot * 8, sparsePage) || !sparsePage)
        return 0;
    uint32_t value = 0;
    if (!readAt(sparsePage + (id & 0x7ff) * 4, value) || (value ^ (id & 0xfffc0000u)) >= 0x3ffff) return 0;
    if (!readAt(pool + 0x50, packed) || !readAt(packed + ((value >> 7) & 0x7ff) * 8, page)) return 0;
    index = value & 0x7f;
    return page;
}

void watch(const char* name, uint32_t hash, uintptr_t actor, uint32_t (&old)[48], bool& have) {
    uint32_t index = 0, now[48];
    const uintptr_t page = findComponent(actor, hash, index);
    if (!page || index != 0 || !safeRead(page, now, sizeof(now))) {
        if (have || !page) LOG("%s: unavailable (page=%p index=%u)", name, reinterpret_cast<void*>(page), index);
        have = false;
        return;
    }
    for (int i = 0; i < 48; ++i) {
        if (have && now[i] == old[i]) continue;
        float f;
        std::memcpy(&f, &now[i], 4);
        LOG("%s +0x%02x %s%08x (%.3f)", name, i * 4, have ? "-> " : "= ", now[i], f);
    }
    std::memcpy(old, now, sizeof(now));
    have = true;
}

void inputProbe() {
    static auto last = std::chrono::steady_clock::now();
    static uint32_t oldMove[48], oldRaw[48];
    static bool haveMove = false, haveRaw = false;
    const auto now = std::chrono::steady_clock::now();
    const auto actor = reinterpret_cast<uintptr_t>(__atomic_load_n(&gBotTickPlayer, __ATOMIC_RELAXED));
    // Report a missing component only once a second.
    const auto wait = haveMove || haveRaw ? std::chrono::milliseconds(100) : std::chrono::milliseconds(1000);
    if (!actor || now - last < wait) return;
    last = now;
    watch("move", 0x018b1887, actor, oldMove, haveMove);  // MoveInputComponent
    watch("raw", 0x3613e513, actor, oldRaw, haveRaw);     // RawMoveInputComponent
}

void updateDetour(void* self) {
    gUpdateOriginal(self);
    inputProbe();
}

struct Module { uintptr_t base = 0; bool buildMatches = false; };

int findGame(dl_phdr_info* info, size_t, void* out) {
    if (!info->dlpi_name || !std::strstr(info->dlpi_name, "libminecraftpe.so")) return 0;
    auto* module = static_cast<Module*>(out);
    module->base = info->dlpi_addr;
    for (int i = 0; i < info->dlpi_phnum; ++i) {
        const auto& ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_NOTE) continue;
        const auto* p = reinterpret_cast<const uint8_t*>(info->dlpi_addr + ph.p_vaddr);
        const auto* end = p + ph.p_memsz;
        while (p + sizeof(Elf64_Nhdr) <= end) {
            const auto* note = reinterpret_cast<const Elf64_Nhdr*>(p);
            const uint8_t* desc = p + sizeof(Elf64_Nhdr) + ((note->n_namesz + 3) & ~3u);
            if (note->n_type == NT_GNU_BUILD_ID && note->n_descsz == 20) {
                char hex[41];
                for (int b = 0; b < 20; ++b) std::snprintf(hex + b * 2, 3, "%02x", desc[b]);
                module->buildMatches = std::strcmp(hex, kBuildId) == 0;
            }
            p = desc + ((note->n_descsz + 3) & ~3u);
        }
    }
    return 1;
}

bool install(void* target, const uint8_t* prologue, void* detour, void** original) {
    if (std::memcmp(target, prologue, 16) != 0) {
        LOG("prologue differs at %p, not hooking", target);
        return false;
    }
    if (pl::memory::hook(target, detour, original) != 0) {
        LOG("hook failed at %p", target);
        return false;
    }
    return true;
}
}  // namespace

void removeProbe() {
    if (gMethodTarget)
        pl::memory::unhook(gMethodTarget, reinterpret_cast<void*>(&methodDetour));
    if (gUpdateTarget)
        pl::memory::unhook(gUpdateTarget, reinterpret_cast<void*>(&updateDetour));
    gMethodTarget = gUpdateTarget = nullptr;
    gBotTickPlayer = nullptr;
    gPlayer = 0;
}

bool installProbe() {
    Module game;
    dl_iterate_phdr(findGame, &game);
    if (!game.base || !game.buildMatches) { LOG("game missing or wrong BuildId"); return false; }

    // The game is well under 512 MB; used only to recognize pointers into it.
    gGameStart = untag(game.base);
    gGameEnd = gGameStart + 0x20000000;

    gBotPlayerVtable = game.base + kPlayerVtableOffset;
    void* method = reinterpret_cast<void*>(game.base + kMethodOffset);
    if (!install(method, kMethodPrologue, reinterpret_cast<void*>(&methodDetour),
                 &gBotMethodOriginal))
        return false;
    gMethodTarget = method;

    void* update = reinterpret_cast<void*>(game.base + kUpdateOffset);
    if (!install(update, kUpdatePrologue, reinterpret_cast<void*>(&updateDetour),
                 reinterpret_cast<void**>(&gUpdateOriginal))) {
        removeProbe();
        return false;
    }
    gUpdateTarget = update;
    LOG("stage 4 hooks installed");
    return true;
}
