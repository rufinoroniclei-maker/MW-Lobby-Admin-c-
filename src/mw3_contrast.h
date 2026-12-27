#pragma once
#include <algorithm>
#include <cstdint>
#include <vector>

namespace mw3image {
// Lift bright lettering above the local HUD background. Seven scanlines per
// initial column and a rolling sum keep processing linear in the crop size.
inline void enhance(const std::uint8_t* src, int stride, std::uint8_t* dest, int destStride,
                    int width, int height) {
    if (!src || !dest || width < 1 || height < 1 || stride < width || destStride < width) return;
    const auto xAt = [width](int x) { return (std::clamp)(x, 0, width-1); };
    const auto row = [=](int y) { return src + (std::clamp)(y, 0, height-1) * stride; };
    std::vector<int> columns(width, 0);
    for (int y = -3; y <= 3; ++y)
        for (int x = 0; x < width; ++x) columns[x] += row(y)[x];
    for (int y = 0; y < height; ++y) {
        int sum = 0;
        for (int x = -3; x <= 3; ++x) sum += columns[xAt(x)];
        for (int x = 0; x < width; ++x) {
            const int background = (sum + 24) / 49;
            // Output black letters on white, suitable for the OCR engine.
            const int level = ((std::max)(background + 82, 185) - int(row(y)[x])) * 4;
            dest[y*destStride+x] = std::uint8_t((std::clamp)(level, 0, 255));
            sum += columns[xAt(x+4)] - columns[xAt(x-3)];
        }
        for (int x = 0; x < width; ++x) columns[x] += row(y+4)[x] - row(y-3)[x];
    }
}
}
