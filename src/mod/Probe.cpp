// Stage 6: walking and mining. Use only in a test world.
// Commands: adb shell setprop debug.bot.cmd "'goto <x> <z>'" | "'mine <block_name>'" | "stop"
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
#include <map>
#include <set>
#include <string>
#include <vector>

#include "Pathfinder.h"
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

constexpr uintptr_t kRegionGetterOffset = 0xf585cfc;    // BlockSource of an actor
constexpr uintptr_t kGameModeInPlayer = 0xa20;
constexpr uintptr_t kGameModeTableOffset = 0x13e45e28;   // table whose methods get logged
constexpr uintptr_t kCreativeDestroyOffset = 0xf9c2fb0;  // sends the action, then destroys
constexpr uintptr_t kMarkBreakingOffset = 0xfc41c74;     // sets player+0xaa2, as the game does
constexpr uintptr_t kModeCheckOffset = 0xf5b290c;        // branch test in the break code (creative?)

enum class Mode { Idle, Goto, Search, Walk, Break };
Mode gMode = Mode::Idle;
std::string gWanted;
std::vector<Pos> gPath;
size_t gStep = 0;
Pos gTarget{};
std::set<Pos> gSkip;
int gBreakTicks = 0, gMined = 0, gFlagKept = 0;
void* gRegion = nullptr;

constexpr int kSearchRadius = 64, kBelow = 16, kAbove = 24, kPerTick = 20000;
int gRing = 0, gStopRing = kSearchRadius;
Pos gCenter{};
std::vector<std::pair<float, Pos>> gFound;

// ---- blocks ----
std::map<const void*, std::string> gNames;
int gLegacyAt = -1, gNameAt = -1;  // found at run time: block -> *(+gLegacyAt) -> string at +gNameAt

// Reads a libc++ string that starts with "minecraft:".
bool readName(uintptr_t at, std::string& out) {
    unsigned char raw[24];
    if (!safeRead(at, raw, sizeof(raw))) return false;
    char text[96]{};
    size_t size = 0;
    if (raw[0] & 1) {
        uint64_t length = 0, data = 0;
        std::memcpy(&length, raw + 8, 8);
        std::memcpy(&data, raw + 16, 8);
        if (length < 11 || length >= sizeof(text) || !safeRead(data, text, length)) return false;
        size = length;
    } else {
        size = raw[0] >> 1;
        if (size < 11 || size > 22) return false;
        std::memcpy(text, raw + 1, size);
    }
    if (std::strncmp(text, "minecraft:", 10) != 0) return false;
    out.assign(text + 10, size - 10);
    return true;
}

std::string blockName(const void* block) {
    const auto known = gNames.find(block);
    if (known != gNames.end()) return known->second;
    const auto at = reinterpret_cast<uintptr_t>(block);
    std::string name;
    uintptr_t legacy = 0;
    if (gNameAt >= 0) {
        if (readAt(at + gLegacyAt, legacy)) readName(legacy + gNameAt, name);
    } else {
        for (int i = 0; i < 0x100 && name.empty(); i += 8) {
            if (!readAt(at + i, legacy) || legacy < 0x10000) continue;
            for (int j = 0; j < 0x180; j += 8)
                if (readName(legacy + j, name)) {
                    gLegacyAt = i;
                    gNameAt = j;
                    LOG("block names: block+0x%x then +0x%x", i, j);
                    break;
                }
        }
    }
    if (!name.empty()) gNames[block] = name;
    return name;
}

std::string nameAt(Pos p) {
    using GetBlock = const void* (*)(void*, const Pos*);
    auto** table = *reinterpret_cast<void***>(gRegion);
    return blockName(reinterpret_cast<GetBlock>(table[2])(gRegion, &p));
}

bool isHazard(const std::string& n) {
    return n == "lava" || n == "flowing_lava" || n == "water" || n == "flowing_water" || n == "fire" ||
           n == "soul_fire" || n == "cactus" || n == "magma" || n == "powder_snow" || n == "sweet_berry_bush";
}
bool isPassable(const std::string& n) {
    return n == "air" || n == "short_grass" || n == "tall_grass" || n == "fern" || n == "large_fern" ||
           n == "dandelion" || n == "poppy" || n == "snow_layer" || n == "deadbush" || n == "torch";
}

// ---- mining ----
float distanceToBlock(const float* eye, Pos p) {
    const float dx = p.x + 0.5f - eye[0], dy = p.y + 0.5f - eye[1], dz = p.z + 0.5f - eye[2];
    return std::sqrt(dx * dx + dy * dy + dz * dz);
}

void startSearch() {
    gRing = 0;
    gStopRing = kSearchRadius;
    gFound.clear();
    gMode = Mode::Search;
}

// Scans outward a few rings per tick. Returns 0 while working, 1 with a path, -1 if nothing is left.
int search(const float* eye) {
    const Pos feet{static_cast<int>(std::floor(eye[0])), static_cast<int>(std::floor(eye[1] - 1.5f)),
                   static_cast<int>(std::floor(eye[2]))};
    if (gRing == 0) gCenter = feet;
    for (int budget = kPerTick; budget > 0 && gRing <= gStopRing; ++gRing) {
        for (int dx = -gRing; dx <= gRing; ++dx) {
            // Only the outline of the square: inner columns were done in earlier rings.
            const int step = (std::abs(dx) == gRing || gRing == 0) ? 1 : 2 * gRing;
            for (int dz = -gRing; dz <= gRing; dz += step)
                for (int dy = -kBelow; dy <= kAbove; ++dy, --budget) {
                    const Pos p{gCenter.x + dx, gCenter.y + dy, gCenter.z + dz};
                    if (!gSkip.count(p) && nameAt(p) == gWanted) gFound.push_back({distanceToBlock(eye, p), p});
                }
        }
        // Once something is found, finish two more rings in case a closer one sits there.
        if (!gFound.empty() && gStopRing == kSearchRadius) gStopRing = std::min(gRing + 2, kSearchRadius);
    }
    if (gRing <= gStopRing) return 0;
    if (gFound.empty()) return -1;

    auto& found = gFound;
    std::sort(found.begin(), found.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    LOG("%zu %s found within %d blocks", found.size(), gWanted.c_str(), gStopRing);

    auto solid = [](Pos p) { return !isPassable(nameAt(p)); };
    auto hazard = [](Pos p) { return isHazard(nameAt(p)); };
    int attempts = 0;
    for (size_t i = 0; i < found.size() && i < 8; ++i) {
        const Pos t = found[i].second;
        std::vector<std::pair<float, Pos>> spots;
        for (int dx = -3; dx <= 3; ++dx)
            for (int dy = -3; dy <= 1; ++dy)
                for (int dz = -3; dz <= 3; ++dz) {
                    const Pos s{t.x + dx, t.y + dy, t.z + dz};
                    const float head[3] = {s.x + 0.5f, s.y + 1.62f, s.z + 0.5f};
                    // Never stand in or directly on the block being broken.
                    if ((!dx && !dz) || distanceToBlock(head, t) > 4.0f) continue;
                    if (solid(s) || solid({s.x, s.y + 1, s.z}) || !solid({s.x, s.y - 1, s.z})) continue;
                    spots.push_back({distanceToBlock(eye, s), s});
                }
        std::sort(spots.begin(), spots.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
        for (size_t k = 0; k < spots.size() && k < 3 && attempts < 12; ++k, ++attempts) {
            gPath = findPath(feet, spots[k].second, solid, 20000, hazard);
            if (gPath.empty()) continue;
            gTarget = t;
            gStep = 0;
            gWalker.active = false;
            LOG("target %d %d %d, path of %zu steps", t.x, t.y, t.z, gPath.size());
            return 1;
        }
        gSkip.insert(t);
    }
    // None of these could be reached: keep looking farther out.
    gFound.clear();
    if (gStopRing >= kSearchRadius) return -1;
    gStopRing = kSearchRadius;
    return 0;
}

void release(const char* reason) {
    const uint8_t idle = 0;
    if (gMode == Mode::Break && gActor) safeWrite(gActor + 0xaa2, &idle, 1);
    if (gHolding && gActor) applyInput(gActor, 0, 0, false);
    gHolding = false;
    gWalker.stop();
    gMode = Mode::Idle;
    LOG("%s", reason);
}

// Turns one walker step into held input, relative to the camera.
void hold(uintptr_t actor, const Walker::Output& out, float yaw, bool jump) {
    const float length = std::hypot(out.vx, out.vz), r = yaw / 57.29578f;
    const float dx = out.vx / length, dz = out.vz / length;
    gForward = -std::sin(r) * dx + std::cos(r) * dz;
    gLeft = std::cos(r) * dx + std::sin(r) * dz;
    gJump = jump || out.jump;
    gHolding = true;
    applyInput(actor, gLeft, gForward, gJump);
}

void breakTick(uintptr_t actor, const float* eye, uintptr_t rotation) {
    uintptr_t mode = 0, table = 0, owner = 0;
    if (!readAt(actor + kGameModeInPlayer, mode) || !readAt(mode, table) || !readAt(mode + 8, owner) ||
        !inGame(table) || owner != actor) {  // survival and creative use different tables
        release("stopped: game mode not found");
        return;
    }
    auto** methods = reinterpret_cast<void**>(table);
    using Start = bool (*)(uintptr_t, const Pos*, uint8_t, bool*);
    using Continue = bool (*)(uintptr_t, const Pos*, uint8_t, const float*, bool*);
    using Stop = void (*)(uintptr_t, const Pos*);

    const float dx = gTarget.x + 0.5f - eye[0], dy = gTarget.y + 0.5f - eye[1], dz = gTarget.z + 0.5f - eye[2];
    const float look[2] = {-std::atan2(dy, std::hypot(dx, dz)) * 57.29578f, std::atan2(-dx, dz) * 57.29578f};
    safeWrite(rotation, look, sizeof(look));
    // Block face turned towards the player: 0 down, 1 up, 2 -z, 3 +z, 4 -x, 5 +x.
    uint8_t face = std::fabs(dy) > std::fabs(dx) && std::fabs(dy) > std::fabs(dz) ? (dy > 0 ? 0 : 1)
                   : std::fabs(dx) > std::fabs(dz)                                ? (dx > 0 ? 4 : 5)
                                                                                  : (dz > 0 ? 2 : 3);
    // Same sequence as the game's own wrappers: start, mark the player as breaking, then continue
    // every tick. The game destroys the block itself from inside continue.
    bool destroyed = false, ok = false;
    const uint8_t idle = 0;
    if (gBreakTicks == 0) {
        ok = reinterpret_cast<Start>(methods[2])(mode, &gTarget, face, &destroyed);
        LOG("start breaking: %d", ok);
    } else {
        // Set the flag in the same instant as the call, so nothing can clear it in between.
        uint8_t before = 0;
        readAt(actor + 0xaa2, before);
        if (before) ++gFlagKept;
        reinterpret_cast<void (*)(uintptr_t)>(gGameStart + kMarkBreakingOffset)(actor);
        ok = reinterpret_cast<Continue>(methods[4])(mode, &gTarget, face, eye, &destroyed);
    }
    if (ok) reinterpret_cast<void (*)(uintptr_t)>(gGameStart + kMarkBreakingOffset)(actor);
    ++gBreakTicks;

    const bool gone = nameAt(gTarget) != gWanted;
    if (gone || !ok || gBreakTicks >= 300) {
        safeWrite(actor + 0xaa2, &idle, 1);
        reinterpret_cast<Stop>(methods[5])(mode, &gTarget);
        if (gone) {
            LOG("broke %d %d %d (total %d)", gTarget.x, gTarget.y, gTarget.z, ++gMined);
        } else {
            LOG("gave up on this block (ok=%d, ticks=%d)", ok, gBreakTicks);
            gSkip.insert(gTarget);
        }
        startSearch();
    } else if (gBreakTicks % 10 == 0) {
        float progress = 0;
        readAt(mode + 0x24, progress);
        Pos stored{};
        readAt(mode + 0x10, stored);
        const bool branch = reinterpret_cast<bool (*)(uintptr_t)>(gGameStart + kModeCheckOffset)(actor);
        LOG("breaking: progress=%.2f ok=%d flagKept=%d/%d modeCheck=%d stored=%d %d %d", progress, ok,
            gFlagKept, gBreakTicks - 1, branch, stored.x, stored.y, stored.z);
    }
}

void readCommand() {
    static char last[PROP_VALUE_MAX] = "";
    static bool primed = false;
    char command[PROP_VALUE_MAX] = "";
    __system_property_get("debug.bot.cmd", command);
    if (!primed) { std::strcpy(last, command); primed = true; }  // ignore a leftover command
    if (std::strcmp(command, last) == 0) return;
    std::strcpy(last, command);

    release("new command");
    float x = 0, z = 0;
    char name[64] = "";
    if (std::sscanf(command, "goto %f %f", &x, &z) == 2) {
        gWalker.start(x, z);
        gMode = Mode::Goto;
    } else if (std::sscanf(command, "mine %63s", name) == 1) {
        gWanted = std::strncmp(name, "minecraft:", 10) == 0 ? name + 10 : name;
        gSkip.clear();
        gMined = 0;
        startSearch();
    }
}

// At most 20 times a second, after the game's update, so no game system is mid-loop.
void botTick() {
    static auto last = std::chrono::steady_clock::now();
    const auto now = std::chrono::steady_clock::now();
    if (now - last < std::chrono::milliseconds(50)) return;
    last = now;
    // Paused or left the world: do not touch the old pointer.
    if (!gActor || now - gLastTick > std::chrono::milliseconds(300)) {
        if (gMode != Mode::Idle) { gHolding = false; gWalker.stop(); gMode = Mode::Idle; LOG("stopped: no player ticks"); }
        return;
    }
    readCommand();
    if (gMode == Mode::Idle) return;

    const uintptr_t actor = gActor;
    uintptr_t state = 0, rotation = 0;
    float eye[3]{}, yaw = 0;
    if (!readAt(actor + 0x230, state) || !readAt(actor + 0x240, rotation) ||
        !safeRead(state, eye, sizeof(eye)) || !readAt(rotation + 4, yaw)) {
        release("stopped: player not readable");
        return;
    }

    if (gMode == Mode::Goto) {
        const auto out = gWalker.tick(eye[0], eye[2]);
        if (out.stopped) release(out.stopped);
        else hold(actor, out, yaw, false);
        return;
    }

    using RegionGetter = void* (*)(uintptr_t);
    gRegion = reinterpret_cast<RegionGetter>(gGameStart + kRegionGetterOffset)(actor);
    if (!gRegion) { release("stopped: no block source"); return; }
    gNames.clear();  // block pointers can differ between worlds

    if (gMode == Mode::Search) {
        const int result = search(eye);
        if (result < 0) release("no reachable block found");
        else if (result > 0) gMode = Mode::Walk;
    } else if (gMode == Mode::Walk) {
        if (!gWalker.active) gWalker.start(gPath[gStep].x + 0.5f, gPath[gStep].z + 0.5f);
        const auto out = gWalker.tick(eye[0], eye[2]);
        if (!out.stopped) {
            hold(actor, out, yaw, gPath[gStep].y > eye[1] - 1.62f + 0.5f);
            return;
        }
        applyInput(actor, 0, 0, false);
        gHolding = false;
        if (std::strcmp(out.stopped, "arrived") != 0) {
            gSkip.insert(gTarget);
            startSearch();
        } else if (++gStep >= gPath.size()) {
            gBreakTicks = 0;
            gFlagKept = 0;
            gMode = Mode::Break;
        }
    } else {
        breakTick(actor, eye, rotation);
    }
}

// Re-applies the held input before each frame's update.
void holdInput() {
    if (gHolding && std::chrono::steady_clock::now() - gLastTick <= std::chrono::milliseconds(300))
        applyInput(gActor, gLeft, gForward, gJump);
}

using MethodFn = uintptr_t (*)(void*);
MethodFn gMethodOriginal = nullptr;

// Only records the local player and that the game is ticking.
uintptr_t methodDetour(void* self) {
    const uintptr_t result = gMethodOriginal(self);
    uintptr_t vtable = 0;
    if (readAt(reinterpret_cast<uintptr_t>(self), vtable) && vtable == gPlayerVtable) {
        gActor = reinterpret_cast<uintptr_t>(self);
        gLastTick = std::chrono::steady_clock::now();
    }
    return result;
}

void updateDetour(void* self) {
    holdInput();
    gUpdateOriginal(self);
    botTick();
}

// ---- logs who calls the game mode, to compare hand breaking with the bot ----
using StartFn = bool (*)(uintptr_t, const Pos*, uint8_t, bool*);
using DestroyFn = bool (*)(uintptr_t, const Pos*, uint8_t);
using ContinueFn = bool (*)(uintptr_t, const Pos*, uint8_t, const float*, bool*);
StartFn gStartOriginal = nullptr;
DestroyFn gDestroyOriginal = nullptr, gHelperOriginal = nullptr;
ContinueFn gContinueOriginal = nullptr;
void* gTraced[4] = {};

void logCall(const char* what, void* caller) {
    const uintptr_t at = untag(reinterpret_cast<uintptr_t>(caller)) & 0x0000ffffffffffffULL;
    if (at >= gGameStart && at < gGameEnd)
        LOG("game called %s from +0x%llx", what, static_cast<unsigned long long>(at - gGameStart));
}

bool startTrace(uintptr_t mode, const Pos* pos, uint8_t face, bool* destroyed) {
    logCall("start", __builtin_return_address(0));
    return gStartOriginal(mode, pos, face, destroyed);
}
bool destroyTrace(uintptr_t mode, const Pos* pos, uint8_t face) {
    logCall("destroy", __builtin_return_address(0));
    return gDestroyOriginal(mode, pos, face);
}
bool helperTrace(uintptr_t mode, const Pos* pos, uint8_t face) {
    logCall("creativeDestroy", __builtin_return_address(0));
    return gHelperOriginal(mode, pos, face);
}
bool continueTrace(uintptr_t mode, const Pos* pos, uint8_t face, const float* at, bool* destroyed) {
    static uint32_t n = 0;
    if (n++ % 20 == 0) logCall("continue", __builtin_return_address(0));
    return gContinueOriginal(mode, pos, face, at, destroyed);
}

void installTraces() {
    auto** table = reinterpret_cast<void**>(gGameStart + kGameModeTableOffset);
    void* targets[4] = {table[2], table[3], table[4],
                        reinterpret_cast<void*>(gGameStart + kCreativeDestroyOffset)};
    void* detours[4] = {reinterpret_cast<void*>(&startTrace), reinterpret_cast<void*>(&destroyTrace),
                        reinterpret_cast<void*>(&continueTrace), reinterpret_cast<void*>(&helperTrace)};
    void** originals[4] = {reinterpret_cast<void**>(&gStartOriginal), reinterpret_cast<void**>(&gDestroyOriginal),
                           reinterpret_cast<void**>(&gContinueOriginal), reinterpret_cast<void**>(&gHelperOriginal)};
    for (int i = 0; i < 4; ++i)
        if (pl::memory::hook(targets[i], detours[i], originals[i]) == 0) gTraced[i] = targets[i];
        else LOG("trace hook %d failed", i);
}

void removeTraces() {
    void* detours[4] = {reinterpret_cast<void*>(&startTrace), reinterpret_cast<void*>(&destroyTrace),
                        reinterpret_cast<void*>(&continueTrace), reinterpret_cast<void*>(&helperTrace)};
    for (int i = 0; i < 4; ++i)
        if (gTraced[i]) pl::memory::unhook(gTraced[i], detours[i]);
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
    removeTraces();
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
    installTraces();
    LOG("stage 6d hooks installed");
    return true;
}
