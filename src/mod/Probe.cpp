// Stage 1 probe: proves that hooking works and that MinecraftGame::update is the frame loop.
// Call installProbe() from your mod's enable() and removeProbe() from disable().
#include <android/log.h>
#include <elf.h>
#include <link.h>
#include <pl/memory/Hook.hpp>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>

#define LOG(...) __android_log_print(ANDROID_LOG_INFO, "BotProbe", __VA_ARGS__)

namespace {
constexpr uintptr_t kUpdateOffset = 0x8ffd838;
constexpr char kBuildId[] = "fe42af0577971740c92ff18cd32978ef4287d824";
constexpr uint8_t kPrologue[] = {0xff, 0x43, 0x02, 0xd1, 0xfd, 0x7b, 0x05, 0xa9,
                                 0xf7, 0x33, 0x00, 0xf9, 0xf6, 0x57, 0x07, 0xa9};

using UpdateFn = void (*)(void*);
UpdateFn gOriginal = nullptr;
void* gTarget = nullptr;

struct Module {
    uintptr_t base = 0;
    bool buildMatches = false;
    char path[512] = "";
    char buildId[129] = "none found";
};

int findGame(dl_phdr_info* info, size_t, void* out) {
    if (!info->dlpi_name || !std::strstr(info->dlpi_name, "libminecraftpe.so")) return 0;
    auto* module = static_cast<Module*>(out);
    module->base = info->dlpi_addr;
    std::snprintf(module->path, sizeof(module->path), "%s", info->dlpi_name);
    for (int i = 0; i < info->dlpi_phnum; ++i) {
        const auto& ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_NOTE) continue;
        const auto* p = reinterpret_cast<const uint8_t*>(info->dlpi_addr + ph.p_vaddr);
        const auto* end = p + ph.p_memsz;
        while (p + sizeof(Elf64_Nhdr) <= end) {
            const auto* note = reinterpret_cast<const Elf64_Nhdr*>(p);
            const uint8_t* desc = p + sizeof(Elf64_Nhdr) + ((note->n_namesz + 3) & ~3u);
            if (note->n_type == NT_GNU_BUILD_ID && note->n_descsz <= 64) {
                for (uint32_t b = 0; b < note->n_descsz; ++b)
                    std::snprintf(module->buildId + b * 2, 3, "%02x", desc[b]);
                module->buildMatches = std::strcmp(module->buildId, kBuildId) == 0;
            }
            p = desc + ((note->n_descsz + 3) & ~3u);
        }
    }
    return 1;
}

// Copies the loaded library once so that the exact same build can be analyzed.
void dumpGame(std::string source) {
    const char* dir = "/sdcard/Android/data/org.levimc.launcher/files";
    mkdir(dir, 0770);
    const std::string out = std::string(dir) + "/libminecraftpe_loaded.so";
    std::ifstream in(source, std::ios::binary);
    std::ofstream dst(out, std::ios::binary | std::ios::trunc);
    if (in && dst && (dst << in.rdbuf()) && dst.flush())
        LOG("copy finished: %s", out.c_str());
    else
        LOG("copy failed: %s", out.c_str());
}

void updateDetour(void* self) {
    gOriginal(self);

    static std::atomic<uint32_t> calls{0};
    static auto last = std::chrono::steady_clock::now();
    const uint32_t n = ++calls;
    const auto now = std::chrono::steady_clock::now();
    if (now - last >= std::chrono::seconds(1)) {
        LOG("update: %u calls/s, this=%p, tid=%d", n, self, static_cast<int>(gettid()));
        calls = 0;
        last = now;
    }
}
}  // namespace

bool installProbe() {
    Module game;
    dl_iterate_phdr(findGame, &game);
    if (!game.base) { LOG("libminecraftpe.so is not loaded"); return false; }
    LOG("game path: %s", game.path);
    LOG("loaded BuildId:   %s", game.buildId);
    LOG("expected BuildId: %s", kBuildId);
    LOG("prologue at offset matches: %s",
        std::memcmp(reinterpret_cast<void*>(game.base + kUpdateOffset), kPrologue,
                    sizeof(kPrologue)) == 0 ? "yes" : "no");
    if (!game.buildMatches) {
        LOG("wrong BuildId, not hooking; copying the loaded library");
        std::thread(dumpGame, std::string(game.path)).detach();
        return false;
    }

    void* target = reinterpret_cast<void*>(game.base + kUpdateOffset);
    if (std::memcmp(target, kPrologue, sizeof(kPrologue)) != 0) {
        LOG("prologue differs (already hooked or modified), not hooking");
        return false;
    }
    if (pl::memory::hook(target, reinterpret_cast<void*>(&updateDetour),
                         reinterpret_cast<void**>(&gOriginal)) != 0) {
        LOG("hook install failed");
        return false;
    }
    gTarget = target;
    LOG("hooked update at %p", target);
    return true;
}

void removeProbe() {
    if (!gTarget) return;
    pl::memory::unhook(gTarget, reinterpret_cast<void*>(&updateDetour));
    gTarget = nullptr;
}
