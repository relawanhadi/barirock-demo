// Stage 3: walks to a target. Writes velocity and yaw, so use only in a test world.
// Command: adb shell setprop debug.bot.cmd "'goto <x> <z>'"   or   "stop"
// Same interface as before: installProbe() from enable(), removeProbe() from disable().
#include <android/log.h>
#include <elf.h>
#include <link.h>
#include <pl/memory/Hook.hpp>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <sys/uio.h>
#include <unistd.h>

#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "Walker.h"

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

void logPlayer() {
    static auto last = std::chrono::steady_clock::now();
    static float lastPos[3]{};
    static bool haveLast = false;
    static uint32_t lastCalls = 0;
    const auto now = std::chrono::steady_clock::now();
    const float seconds = std::chrono::duration<float>(now - last).count();
    if (seconds < 1.0f) return;
    last = now;

    const uint32_t calls = __atomic_load_n(&gBotCalls, __ATOMIC_RELAXED);
    const uint32_t newCalls = calls - lastCalls;
    lastCalls = calls;
    const auto latest = reinterpret_cast<uintptr_t>(__atomic_load_n(&gBotTickPlayer, __ATOMIC_RELAXED));
    if (latest && latest != gPlayer) { gPlayer = latest; haveLast = false; }

    if (!gPlayer) { LOG("waiting for player: walk a few steps"); return; }
    LOG("player method calls since last report: %u", newCalls);
    float v[9];
    uint32_t category = 0;
    if (!readActor(gPlayer, v, category)) {
        LOG("player %p no longer looks valid", reinterpret_cast<void*>(gPlayer));
        gPlayer = 0;
        gBotTickPlayer = nullptr;
        haveLast = false;
        return;
    }
    const float moved = haveLast ? std::hypot(v[0] - lastPos[0], v[2] - lastPos[2]) / seconds : 0.0f;
    std::memcpy(lastPos, v, sizeof(lastPos));
    haveLast = true;
    LOG("actor=%p cat=0x%x pos=(%.2f %.2f %.2f) delta=(%.3f %.3f %.3f) measured=%.2f blocks/s",
        reinterpret_cast<void*>(gPlayer), category, v[0], v[1], v[2], v[6], v[7], v[8], moved);
}

bool safeWrite(uintptr_t address, const void* in, size_t size) {
    iovec local{const_cast<void*>(in), size};
    iovec remote{reinterpret_cast<void*>(address & 0x00ffffffffffffffULL), size};
    return syscall(SYS_process_vm_writev, getpid(), &local, 1, &remote, 1, 0) ==
           static_cast<long>(size);
}

Walker gWalker;

// Runs before the game's update, at most once per 50 ms.
void botTick() {
    static auto last = std::chrono::steady_clock::now();
    static auto lastPlayerTick = last;
    static uint32_t seenCalls = 0;
    static char lastCommand[PROP_VALUE_MAX] = "";
    static bool primed = false;
    const auto now = std::chrono::steady_clock::now();
    if (now - last < std::chrono::milliseconds(50)) return;
    last = now;

    const uint32_t calls = __atomic_load_n(&gBotCalls, __ATOMIC_RELAXED);
    if (calls != seenCalls) { seenCalls = calls; lastPlayerTick = now; }

    char command[PROP_VALUE_MAX] = "";
    __system_property_get("debug.bot.cmd", command);
    if (!primed) { std::strcpy(lastCommand, command); primed = true; }  // ignore a leftover command
    if (std::strcmp(command, lastCommand) != 0) {
        std::strcpy(lastCommand, command);
        float x = 0, z = 0;
        if (std::sscanf(command, "goto %f %f", &x, &z) == 2) { gWalker.start(x, z); LOG("walking to %.1f %.1f", x, z); }
        else { gWalker.stop(); LOG("stopped"); }
    }
    if (!gWalker.active) return;

    // Paused or left the world: the player's method stops running.
    if (now - lastPlayerTick > std::chrono::milliseconds(300)) { gWalker.stop(); LOG("stopped: no player ticks"); return; }

    const auto actor = reinterpret_cast<uintptr_t>(__atomic_load_n(&gBotTickPlayer, __ATOMIC_RELAXED));
    float v[9];
    uint32_t category = 0;
    uintptr_t state = 0, rotation = 0;
    if (!actor || !readActor(actor, v, category) || !safeRead(actor + 0x230, &state, 8) ||
        !safeRead(actor + 0x240, &rotation, 8)) {
        gWalker.stop(); LOG("stopped: player not readable"); return;
    }
    const bool onGround = std::fabs(v[7] + 0.0784f) < 0.01f;
    const auto out = gWalker.tick(v[0], v[2], onGround);
    if (out.stopped) {
        const float zero = 0;
        safeWrite(state + 0x18, &zero, 4);
        safeWrite(state + 0x20, &zero, 4);
        LOG("%s at %.2f %.2f %.2f", out.stopped, v[0], v[1], v[2]);
        return;
    }
    safeWrite(state + 0x18, &out.vx, 4);
    safeWrite(state + 0x20, &out.vz, 4);
    if (out.jump) { const float up = 0.42f; safeWrite(state + 0x1c, &up, 4); }
    safeWrite(rotation + 4, &out.yaw, 4);
}

void updateDetour(void* self) {
    botTick();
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
    LOG("stage 3 hooks installed");
    return true;
}
