// Stage 2b probe (read-only): finds which argument (or pointer inside it) is the local player.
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
__attribute__((visibility("hidden"), used)) uintptr_t gBotArgs[3] = {};
__attribute__((visibility("hidden"), used)) uint32_t gBotCalls = 0;
__attribute__((visibility("hidden"), used)) void* gBotInventoryOriginal = nullptr;
}

namespace {
constexpr char kBuildId[] = "fe42af0577971740c92ff18cd32978ef4287d824";
constexpr uintptr_t kUpdateOffset = 0x8ffd838;
constexpr uintptr_t kInventoryOffset = 0xa500020;  // LocalPlayer::sendComplexInventoryTransaction
constexpr uint8_t kUpdatePrologue[] = {0xff, 0x43, 0x02, 0xd1, 0xfd, 0x7b, 0x05, 0xa9,
                                       0xf7, 0x33, 0x00, 0xf9, 0xf6, 0x57, 0x07, 0xa9};
constexpr uint8_t kInventoryPrologue[] = {0xff, 0x83, 0x03, 0xd1, 0xfd, 0x7b, 0x08, 0xa9,
                                          0xfc, 0x6f, 0x09, 0xa9, 0xfa, 0x67, 0x0a, 0xa9};

// Records x0-x2 and jumps on. Touches only the scratch registers x16 and x17, so every
// argument register reaches the original unchanged.
__attribute__((naked)) void inventoryDetour() {
    asm volatile(
        "adrp x16, gBotArgs\n"
        "add  x16, x16, :lo12:gBotArgs\n"
        "stp  x0, x1, [x16]\n"
        "str  x2, [x16, #16]\n"
        "adrp x16, gBotCalls\n"
        "ldr  w17, [x16, :lo12:gBotCalls]\n"
        "add  w17, w17, #1\n"
        "str  w17, [x16, :lo12:gBotCalls]\n"
        "adrp x16, gBotInventoryOriginal\n"
        "ldr  x16, [x16, :lo12:gBotInventoryOriginal]\n"
        "br   x16\n");
}

uintptr_t gGameStart = 0, gGameEnd = 0;
uintptr_t gPlayer = 0;

using UpdateFn = void (*)(void*);
UpdateFn gUpdateOriginal = nullptr;
void* gUpdateTarget = nullptr;
void* gInventoryTarget = nullptr;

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

// Checks each captured argument, then every pointer in its first 0x200 bytes.
void searchForPlayer() {
    int found = 0;
    for (int arg = 0; arg < 3; ++arg) {
        const uintptr_t root = __atomic_load_n(&gBotArgs[arg], __ATOMIC_RELAXED);
        LOG("x%d = %p", arg, reinterpret_cast<void*>(root));
        for (int off = -8; off < 0x200; off += 8) {  // -8 stands for the argument itself
            uintptr_t candidate = root;
            if (off >= 0 && !safeRead(root + off, &candidate, 8)) continue;
            float v[9];
            uint32_t category = 0;
            if (!readActor(candidate, v, category) || found >= 12) continue;
            ++found;
            LOG("candidate x%d%s+0x%x = %p cat=0x%x pos=(%.2f %.2f %.2f)", arg,
                off < 0 ? " itself" : "", off < 0 ? 0 : off, reinterpret_cast<void*>(candidate),
                category, v[0], v[1], v[2]);
            if (!gPlayer) gPlayer = candidate;
        }
    }
    LOG("search done, %d candidate(s)", found);
}

void logPlayer() {
    static uint32_t handled = 0;
    const uint32_t calls = __atomic_load_n(&gBotCalls, __ATOMIC_RELAXED);
    if (!gPlayer && calls != handled) { handled = calls; searchForPlayer(); }

    static auto last = std::chrono::steady_clock::now();
    static float lastPos[3]{};
    static bool haveLast = false;
    const auto now = std::chrono::steady_clock::now();
    const float seconds = std::chrono::duration<float>(now - last).count();
    if (seconds < 1.0f) return;
    last = now;

    if (!gPlayer) { LOG("waiting for player: drop or move an item"); return; }
    float v[9];
    uint32_t category = 0;
    if (!readActor(gPlayer, v, category)) {
        LOG("player %p no longer looks valid", reinterpret_cast<void*>(gPlayer));
        gPlayer = 0;
        haveLast = false;
        return;
    }
    const float moved = haveLast ? std::hypot(v[0] - lastPos[0], v[2] - lastPos[2]) / seconds : 0.0f;
    std::memcpy(lastPos, v, sizeof(lastPos));
    haveLast = true;
    LOG("actor=%p cat=0x%x pos=(%.2f %.2f %.2f) delta=(%.3f %.3f %.3f) measured=%.2f blocks/s",
        reinterpret_cast<void*>(gPlayer), category, v[0], v[1], v[2], v[6], v[7], v[8], moved);

    // Unverified guesses from the usual Bedrock layout: hitbox at +0x238, rotation at +0x240.
    uintptr_t boxPtr = 0, rotPtr = 0, vtable = 0;
    float box[6]{}, rot[2]{};
    if (safeRead(gPlayer + 0x238, &boxPtr, 8) && safeRead(boxPtr, box, sizeof(box)))
        LOG("  box min=(%.2f %.2f %.2f) max=(%.2f %.2f %.2f)", box[0], box[1], box[2], box[3], box[4], box[5]);
    if (safeRead(gPlayer + 0x240, &rotPtr, 8) && safeRead(rotPtr, rot, sizeof(rot)))
        LOG("  rot=(%.1f %.1f)", rot[0], rot[1]);
    if (safeRead(gPlayer, &vtable, 8))
        LOG("  vtable offset=0x%llx", static_cast<unsigned long long>(untag(vtable) - gGameStart));
}

void updateDetour(void* self) {
    gUpdateOriginal(self);
    logPlayer();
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
    if (gInventoryTarget)
        pl::memory::unhook(gInventoryTarget, reinterpret_cast<void*>(&inventoryDetour));
    if (gUpdateTarget)
        pl::memory::unhook(gUpdateTarget, reinterpret_cast<void*>(&updateDetour));
    gInventoryTarget = gUpdateTarget = nullptr;
    gPlayer = 0;
}

bool installProbe() {
    Module game;
    dl_iterate_phdr(findGame, &game);
    if (!game.base || !game.buildMatches) { LOG("game missing or wrong BuildId"); return false; }

    // The game is well under 512 MB; used only to recognize pointers into it.
    gGameStart = untag(game.base);
    gGameEnd = gGameStart + 0x20000000;

    void* inventory = reinterpret_cast<void*>(game.base + kInventoryOffset);
    if (!install(inventory, kInventoryPrologue, reinterpret_cast<void*>(&inventoryDetour),
                 &gBotInventoryOriginal))
        return false;
    gInventoryTarget = inventory;

    void* update = reinterpret_cast<void*>(game.base + kUpdateOffset);
    if (!install(update, kUpdatePrologue, reinterpret_cast<void*>(&updateDetour),
                 reinterpret_cast<void**>(&gUpdateOriginal))) {
        removeProbe();
        return false;
    }
    gUpdateTarget = update;
    LOG("stage 2 hooks installed");
    return true;
}
