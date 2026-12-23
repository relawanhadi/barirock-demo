// Stage 5: walks to a target by writing the movement inputs. Use only in a test world.
// Command: adb shell setprop debug.bot.cmd "'goto <x> <z>'"   or   "stop"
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

namespace {
constexpr char kBuildId[] = "fe42af0577971740c92ff18cd32978ef4287d824";
constexpr uintptr_t kUpdateOffset = 0x8ffd838;
constexpr uintptr_t kMethodOffset = 0xfc2700c;      // local player vtable entry +0x5b8
constexpr uintptr_t kPlayerVtableOffset = 0x13bc81f0;
constexpr uint8_t kUpdatePrologue[] = {0xff, 0x43, 0x02, 0xd1, 0xfd, 0x7b, 0x05, 0xa9,
                                       0xf7, 0x33, 0x00, 0xf9, 0xf6, 0x57, 0x07, 0xa9};
constexpr uint8_t kMethodPrologue[] = {0xff, 0x83, 0x02, 0xd1, 0xfd, 0x7b, 0x06, 0xa9,
                                       0xf7, 0x3b, 0x00, 0xf9, 0xf6, 0x57, 0x08, 0xa9};

uintptr_t gGameStart = 0, gGameEnd = 0;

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

bool safeWrite(uintptr_t address, const void* in, size_t size) {
    iovec local{const_cast<void*>(in), size};
    iovec remote{reinterpret_cast<void*>(address & 0x00ffffffffffffffULL), size};
    return syscall(SYS_process_vm_writev, getpid(), &local, 1, &remote, 1, 0) ==
           static_cast<long>(size);
}

uintptr_t gPlayerVtable = 0, gActor = 0;
Walker gWalker;
float gLeft = 0, gForward = 0;  // input currently being held
bool gJump = false, gHolding = false;
std::chrono::steady_clock::time_point gLastTick;
int gWrites = 0, gOverwritten = 0;

// Writes the held input into both input components. Jump is the only flag touched.
void applyInput(uintptr_t actor, float left, float forward, bool jump) {
    struct Target { uint32_t hash; int vectors[3]; int flags[2]; };
    static const Target targets[] = {
        {0x018b1887, {0x04, 0x14, 0x24}, {0x00, 0x10}},  // MoveInputComponent
        {0x3613e513, {0x04, 0x10, -1}, {0x00, -1}},      // RawMoveInputComponent
    };
    for (const auto& t : targets) {
        uint32_t index = 0;
        const uintptr_t page = findComponent(actor, t.hash, index);
        if (!page || index != 0) continue;
        const float vector[2] = {left, forward};
        for (int offset : t.vectors)
            if (offset >= 0) safeWrite(page + offset, vector, sizeof(vector));
        for (int offset : t.flags) {
            uint32_t flags = 0;
            if (offset < 0 || !readAt(page + offset, flags)) continue;
            flags = jump ? flags | 0x04000080u : flags & ~0x04000080u;
            safeWrite(page + offset, &flags, sizeof(flags));
        }
    }
}

void release(const char* reason) {
    if (gHolding && gActor) applyInput(gActor, 0, 0, false);
    gHolding = false;
    gWalker.stop();
    LOG("%s", reason);
}

// Read-only: looks in the player for an object that points back to it, as a GameMode does.
void searchGameMode(uintptr_t actor) {
    int found = 0;
    for (uintptr_t off = 0x20; off < 0x1400 && found < 10; off += 8) {
        uintptr_t object = 0, vtable = 0, owner = 0;
        if (!readAt(actor + off, object) || !readAt(object, vtable) || !inGame(vtable) ||
            !readAt(object + 8, owner) || owner != actor)
            continue;
        ++found;
        LOG("back-pointer object: player+0x%llx vtable offset=0x%llx",
            static_cast<unsigned long long>(off),
            static_cast<unsigned long long>(untag(vtable) - gGameStart));
    }
    LOG("game mode search done, %d object(s)", found);
}

// Runs once per game tick, after the local player's own method.
void botTick(uintptr_t actor) {
    static char lastCommand[PROP_VALUE_MAX] = "";
    static bool primed = false;
    static int ticks = 0;
    if (actor != gActor) searchGameMode(actor);
    gActor = actor;
    gLastTick = std::chrono::steady_clock::now();

    char command[PROP_VALUE_MAX] = "";
    __system_property_get("debug.bot.cmd", command);
    if (!primed) { std::strcpy(lastCommand, command); primed = true; }  // ignore a leftover command
    if (std::strcmp(command, lastCommand) != 0) {
        std::strcpy(lastCommand, command);
        float x = 0, z = 0;
        if (std::sscanf(command, "goto %f %f", &x, &z) == 2) {
            gWalker.start(x, z);
            gWrites = gOverwritten = 0;
            LOG("walking to %.1f %.1f", x, z);
        } else {
            release("stopped");
        }
    }
    if (!gWalker.active) return;

    uintptr_t state = 0, rotation = 0;
    float pos[3]{}, yaw = 0;
    if (!readAt(actor + 0x230, state) || !readAt(actor + 0x240, rotation) ||
        !safeRead(state, pos, sizeof(pos)) || !readAt(rotation + 4, yaw)) {
        release("stopped: player not readable");
        return;
    }
    const auto out = gWalker.tick(pos[0], pos[2]);
    if (out.stopped) { release(out.stopped); return; }

    // World direction to camera-relative input. Yaw 0 faces +Z, and +x input is left.
    const float length = std::hypot(out.vx, out.vz), r = yaw / 57.29578f;
    const float dx = out.vx / length, dz = out.vz / length;
    gForward = -std::sin(r) * dx + std::cos(r) * dz;
    gLeft = std::cos(r) * dx + std::sin(r) * dz;
    gJump = out.jump;
    gHolding = true;
    applyInput(actor, gLeft, gForward, gJump);
    if (++ticks % 20 == 0)
        LOG("pos=%.2f %.2f %.2f input=(%.2f %.2f) overwritten %d/%d", pos[0], pos[1], pos[2],
            gLeft, gForward, gOverwritten, gWrites);
}

// Re-applies the held input before each frame's update, and counts how often the game reset it.
void holdInput() {
    if (!gHolding) return;
    if (std::chrono::steady_clock::now() - gLastTick > std::chrono::milliseconds(300)) {
        gHolding = false;  // paused or left the world: do not touch the old pointer
        gWalker.stop();
        LOG("stopped: no player ticks");
        return;
    }
    uint32_t index = 0;
    const uintptr_t page = findComponent(gActor, 0x018b1887, index);
    float current = 0;
    if (page && index == 0 && readAt(page + 0x08, current)) {
        ++gWrites;
        if (current != gForward) ++gOverwritten;
    }
    applyInput(gActor, gLeft, gForward, gJump);
}

using MethodFn = uintptr_t (*)(void*);
MethodFn gMethodOriginal = nullptr;

uintptr_t methodDetour(void* self) {
    const uintptr_t result = gMethodOriginal(self);
    uintptr_t vtable = 0;
    if (readAt(reinterpret_cast<uintptr_t>(self), vtable) && vtable == gPlayerVtable)
        botTick(reinterpret_cast<uintptr_t>(self));
    return result;
}

void updateDetour(void* self) {
    holdInput();
    gUpdateOriginal(self);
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
    gHolding = false;
    gWalker.stop();
}

bool installProbe() {
    Module game;
    dl_iterate_phdr(findGame, &game);
    if (!game.base || !game.buildMatches) { LOG("game missing or wrong BuildId"); return false; }

    // The game is well under 512 MB; used only to recognize pointers into it.
    gGameStart = untag(game.base);
    gGameEnd = gGameStart + 0x20000000;

    gPlayerVtable = game.base + kPlayerVtableOffset;
    void* method = reinterpret_cast<void*>(game.base + kMethodOffset);
    if (!install(method, kMethodPrologue, reinterpret_cast<void*>(&methodDetour),
                 reinterpret_cast<void**>(&gMethodOriginal)))
        return false;
    gMethodTarget = method;

    void* update = reinterpret_cast<void*>(game.base + kUpdateOffset);
    if (!install(update, kUpdatePrologue, reinterpret_cast<void*>(&updateDetour),
                 reinterpret_cast<void**>(&gUpdateOriginal))) {
        removeProbe();
        return false;
    }
    gUpdateTarget = update;
    LOG("stage 5 hooks installed");
    return true;
}
