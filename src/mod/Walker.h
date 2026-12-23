// Pure steering logic: no game access, so it can be tested on a PC.
#pragma once
#include <cmath>

struct Walker {
    bool active = false;
    float goalX = 0, goalZ = 0;
    float bestDistance = 0;
    int stalledTicks = 0;

    struct Output { float vx = 0, vz = 0, yaw = 0; bool jump = false; const char* stopped = nullptr; };

    void start(float x, float z) { active = true; goalX = x; goalZ = z; bestDistance = 1e9f; stalledTicks = 0; }
    void stop() { active = false; }

    // Call once per game tick (20 Hz).
    Output tick(float x, float z) {
        Output out;
        const float dx = goalX - x, dz = goalZ - z;
        const float distance = std::hypot(dx, dz);
        if (distance < 0.3f) { active = false; out.stopped = "arrived"; return out; }
        if (distance < bestDistance - 0.1f) { bestDistance = distance; stalledTicks = 0; }
        else ++stalledTicks;
        if (stalledTicks > 60) { active = false; out.stopped = "stuck"; return out; }

        const float speed = distance < 0.6f ? 0.1f : 0.2f;  // blocks per tick
        out.vx = dx / distance * speed;
        out.vz = dz / distance * speed;
        out.yaw = std::atan2(-dx, dz) * 57.29578f;          // 0 = +Z, 90 = -X
        out.jump = stalledTicks > 8 && stalledTicks % 15 >= 9 && stalledTicks % 15 < 12;  // short press
        return out;
    }
};
