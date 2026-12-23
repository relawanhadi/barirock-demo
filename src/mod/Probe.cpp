// Stage 2 probe (read-only): captures the local player, then logs its state once a second.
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
__attribute__((visibility("hidden"), used)) void* gBotPlayer = nullptr;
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

// Records x0 and jumps on. Touches only the scratch register x16, so every argument
// register reaches the original unchanged, whatever its real signature is.
__attribute__((naked)) void inventoryDetour() {
    asm volatile(
        "adrp x16, gBotPlayer\n"
        "str  x0, [x16, :lo12:gBotPlayer]\n"
        "adrp x16, gBotInventoryOriginal\n"
        "ldr  x16, [x16, :lo12:gBotInventoryOriginal]\n"
        "br   x16\n");
}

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

void logPlayer() {
    static auto last = std::chrono::steady_clock::now();
    static float lastPos[3]{};
    static bool haveLast = false;
    const auto now = std::chrono::steady_clock::now();
    const float seconds = std::chrono::duration<float>(now - last).count();
    if (seconds < 1.0f) return;
    last = now;

    const auto actor = reinterpret_cast<uintptr_t>(__atomic_load_n(&gBotPlayer, __ATOMIC_RELAXED));
    if (!actor) { LOG("waiting for player: drop or move an item"); return; }

    uint32_t category = 0;
    uintptr_t state = 0;
    float v[9]{};  // presumed: position, previous position, per-tick velocity
    if (!safeRead(actor + 0x228, &category, sizeof(category)) ||
        !safeRead(actor + 0x230, &state, sizeof(state)) || !safeRead(state, v, sizeof(v))) {
        LOG("player %p is not readable", reinterpret_cast<void*>(actor));
        haveLast = false;
        return;
    }
    const float moved = haveLast ? std::hypot(v[0] - lastPos[0], v[2] - lastPos[2]) / seconds : 0.0f;
    std::memcpy(lastPos, v, sizeof(lastPos));
    haveLast = true;
    LOG("actor=%p cat=0x%x pos=(%.2f %.2f %.2f) delta=(%.3f %.3f %.3f) measured=%.2f blocks/s",
        reinterpret_cast<void*>(actor), category, v[0], v[1], v[2], v[6], v[7], v[8], moved);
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
    gBotPlayer = nullptr;
}

bool installProbe() {
    Module game;
    dl_iterate_phdr(findGame, &game);
    if (!game.base || !game.buildMatches) { LOG("game missing or wrong BuildId"); return false; }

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
