// A* over standable block positions.
#pragma once
#include <algorithm>
#include <cmath>
#include <functional>
#include <map>
#include <queue>
#include <tuple>
#include <vector>

struct Pos {
    int x, y, z;
    bool operator<(const Pos& o) const { return std::tie(x, y, z) < std::tie(o.x, o.y, o.z); }
    bool operator==(const Pos& o) const { return x == o.x && y == o.y && z == o.z; }
};

// solid(p) must treat hazards such as lava as unusable before this is used in game.
inline std::vector<Pos> findPath(Pos start, Pos goal, const std::function<bool(Pos)>& solid,
                                 int maxExpanded = 20000,
                                 const std::function<bool(Pos)>& hazard = {}) {
    auto open2 = [&](Pos p) { return !solid(p) && !solid({p.x, p.y + 1, p.z}); };
    auto standable = [&](Pos p) { const Pos below{p.x, p.y - 1, p.z}; return open2(p) && solid(below) && !(hazard && hazard(below)); };
    auto h = [&](Pos p) {
        const float dx = std::abs(p.x - goal.x), dz = std::abs(p.z - goal.z);
        return std::max(dx, dz) + 0.414f * std::min(dx, dz);
    };
    using Node = std::pair<float, Pos>;
    auto later = [](const Node& a, const Node& b) { return a.first > b.first; };
    std::priority_queue<Node, std::vector<Node>, decltype(later)> queue(later);
    std::map<Pos, float> cost{{start, 0.0f}};
    std::map<Pos, Pos> parent;
    queue.push({h(start), start});

    for (int n = 0; !queue.empty() && n < maxExpanded; ++n) {
        const Pos at = queue.top().second;
        queue.pop();
        if (at == goal) {
            std::vector<Pos> path{at};
            while (parent.count(path.back())) path.push_back(parent.at(path.back()));
            std::reverse(path.begin(), path.end());
            return path;
        }
        for (int dx = -1; dx <= 1; ++dx)
            for (int dz = -1; dz <= 1; ++dz) {
                if (!dx && !dz) continue;
                const bool diagonal = dx && dz;
                // No corner cutting.
                if (diagonal && (!open2({at.x + dx, at.y, at.z}) || !open2({at.x, at.y, at.z + dz}))) continue;
                for (int dy = 1; dy >= -3; --dy) {
                    const Pos next{at.x + dx, at.y + dy, at.z + dz};
                    if (!standable(next)) continue;
                    if (diagonal && dy != 0) continue;
                    if (dy == 1 && solid({at.x, at.y + 2, at.z})) continue;  // headroom to jump
                    bool clear = true;                                       // column to fall through
                    for (int y = next.y + 2; y <= at.y + 1; ++y)
                        if (solid({next.x, y, next.z})) clear = false;
                    if (!clear) continue;
                    const float c = cost.at(at) + (diagonal ? 1.414f : 1.0f) + std::abs(dy) * 0.5f;
                    if (cost.count(next) && cost.at(next) <= c) continue;
                    cost[next] = c;
                    parent.insert_or_assign(next, at);
                    queue.push({c + h(next), next});
                }
            }
    }
    return {};
}
