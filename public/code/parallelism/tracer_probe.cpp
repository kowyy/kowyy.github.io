// Small path tracer used for the measurements in the article.
// g++ -O3 -march=native -std=c++20 tracer_probe.cpp -ltbb -o tracer_probe
// ./tracer_probe scaling | grain | determinism | rows | sharing | layout | image > out.ppm
#include <tbb/tbb.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <random>
#include <string>
#include <vector>

struct vec { double x{}, y{}, z{}; };
vec operator+(vec a, vec b) { return {a.x + b.x, a.y + b.y, a.z + b.z}; }
vec operator-(vec a, vec b) { return {a.x - b.x, a.y - b.y, a.z - b.z}; }
vec operator*(vec a, vec b) { return {a.x * b.x, a.y * b.y, a.z * b.z}; }
vec operator*(vec a, double k) { return {a.x * k, a.y * k, a.z * k}; }
double dot(vec a, vec b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
vec unit(vec a) { return a * (1 / std::sqrt(dot(a, a))); }

using Rng = std::mt19937_64;
double uniform(Rng& g) { return std::uniform_real_distribution<double>(0, 1)(g); }
vec in_sphere(Rng& g) {
    for (;;) {
        vec p{2 * uniform(g) - 1, 2 * uniform(g) - 1, 2 * uniform(g) - 1};
        if (dot(p, p) < 1) return p;
    }
}

struct Sphere { vec c; double r; vec albedo; double fuzz; };  // fuzz < 0: matte
struct Hit { double t; vec p, n; Sphere const* s; };

std::vector<Sphere> make_scene() {
    Rng g{7};
    std::vector<Sphere> s{{{0, -1000, 0}, 1000, {.5, .5, .5}, -1}};
    for (int a = -5; a < 5; ++a)
        for (int b = -5; b < 5; ++b)
            s.push_back({{a + .8 * uniform(g), .2, b + .8 * uniform(g)}, .2,
                         {uniform(g), uniform(g), uniform(g)}, uniform(g) < .6 ? -1 : .3 * uniform(g)});
    s.push_back({{0, 1, 0}, 1, {.9, .9, .9}, 0});
    s.push_back({{-3, 1, 0}, 1, {.4, .2, .1}, -1});
    s.push_back({{3, 1, 0}, 1, {.7, .6, .5}, 0});
    return s;
}
std::vector<Sphere> const scene = make_scene();

bool hit(vec o, vec d, Hit& h) {
    double best = 1e30;
    Sphere const* who = nullptr;
    double const a = dot(d, d);
    for (auto const& s : scene) {
        vec const oc = o - s.c;
        double const half = dot(oc, d), disc = half * half - a * (dot(oc, oc) - s.r * s.r);
        if (disc < 0) continue;
        double const q = std::sqrt(disc);
        double t = (-half - q) / a;
        if (t < 1e-3) t = (-half + q) / a;
        if (t > 1e-3 && t < best) { best = t; who = &s; }
    }
    if (!who) return false;
    vec const p = o + d * best;
    h = {best, p, (p - who->c) * (1 / who->r), who};
    return true;
}

vec ray_color(vec o, vec d, int depth, Rng& g) {
    if (depth <= 0) return {};
    Hit h;
    if (!hit(o, d, h)) {
        double const t = .5 * (unit(d).y + 1);
        return vec{1, 1, 1} * (1 - t) + vec{.5, .7, 1} * t;
    }
    vec const jitter = in_sphere(g);
    vec out = h.s->fuzz < 0 ? h.n + unit(jitter)
                            : unit(d) - h.n * (2 * dot(unit(d), h.n)) + jitter * h.s->fuzz;
    if (h.s->fuzz >= 0 && dot(out, h.n) <= 0) return {};
    return h.s->albedo * ray_color(h.p, out, depth - 1, g);
}

constexpr int W = 480, H = 270, SPP = 12, DEPTH = 8;
vec const eye{9, 2, 4}, fwd = unit(vec{0, .6, 0} - eye), right = unit(vec{-fwd.z, 0, fwd.x}),
          up{right.y * fwd.z - right.z * fwd.y, right.z * fwd.x - right.x * fwd.z, right.x * fwd.y - right.y * fwd.x};

void render_row(int j, std::vector<vec>& img, Rng& g) {
    for (int i = 0; i < W; ++i) {
        vec sum;
        for (int s = 0; s < SPP; ++s) {
            double const x = ((i + uniform(g)) / W - .5) * .75, y = (.5 - (j + uniform(g)) / H) * .75 * H / W;
            sum = sum + ray_color(eye, fwd + right * x + up * y, DEPTH, g);
        }
        img[std::size_t(j) * W + i] = sum * (1. / SPP);
    }
}

using Clock = std::chrono::steady_clock;
template <class F> double ms(F&& f) {
    auto const t = Clock::now();
    f();
    return std::chrono::duration<double, std::milli>(Clock::now() - t).count();
}
template <class F> double median(int n, F&& f) {
    std::vector<double> v(n);
    for (auto& x : v) x = ms(f);
    std::sort(v.begin(), v.end());
    return v[n / 2];
}
std::uint64_t row_seed(int j) {  // splitmix64: neighbouring rows get unrelated seeds
    std::uint64_t z = (std::uint64_t(j) + 1) * 0x9e3779b97f4a7c15ull;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}
template <class Part> void render(std::vector<vec>& img, int grain, Part const& part) {
    tbb::parallel_for(tbb::blocked_range<int>(0, H, grain), [&](auto const& r) {
        for (int j = r.begin(); j != r.end(); ++j) { Rng g{row_seed(j)}; render_row(j, img, g); }
    }, part);
}
void render_per_thread_rng(std::vector<vec>& img) {
    std::atomic<std::uint64_t> next{0};
    tbb::enumerable_thread_specific<Rng> rngs([&] { return Rng{row_seed(int(next++))}; });
    tbb::parallel_for(tbb::blocked_range<int>(0, H, 1), [&](auto const& r) {
        for (int j = r.begin(); j != r.end(); ++j) render_row(j, img, rngs.local());
    });
}
std::uint64_t digest(std::vector<vec> const& img) {
    std::uint64_t h = 1469598103934665603ull;
    for (auto const& p : img)
        for (double v : {p.x, p.y, p.z}) h = (h ^ std::uint64_t(255.999 * std::sqrt(std::clamp(v, 0., .999)))) * 1099511628211ull;
    return h;
}

int main(int argc, char** argv) {
    std::string const mode = argc > 1 ? argv[1] : "scaling";
    std::vector<vec> img(std::size_t(W) * H);
    if (mode == "scaling") {
        double base = 0;
        for (int t : {1, 2, 3, 4, 5, 6, 7, 8}) {
            tbb::global_control gc(tbb::global_control::max_allowed_parallelism, t);
            render(img, 1, tbb::auto_partitioner{});
            double const m = median(5, [&] { render(img, 1, tbb::auto_partitioner{}); });
            if (t == 1) base = m;
            std::cout << t << " threads  " << m << " ms  x" << base / m << '\n';
        }
    } else if (mode == "grain") {
        render(img, 1, tbb::auto_partitioner{});
        for (int g : {1, 4, 16, 50, 135}) {
            std::cout << "grain " << g << "  static " << median(5, [&] { render(img, g, tbb::static_partitioner{}); })
                      << "  auto " << median(5, [&] { render(img, g, tbb::auto_partitioner{}); })
                      << "  simple " << median(5, [&] { render(img, g, tbb::simple_partitioner{}); }) << '\n';
        }
    } else if (mode == "determinism") {
        for (int k = 0; k < 5; ++k) {
            render_per_thread_rng(img);
            auto const a = digest(img);
            render(img, 1, tbb::auto_partitioner{});
            std::cout << std::hex << "per-thread " << a << "  per-row " << digest(img) << '\n';
        }
    } else if (mode == "rows") {
        std::vector<std::vector<double>> t(H);
        for (int k = 0; k < 5; ++k)
            for (int j = 0; j < H; ++j) t[j].push_back(ms([&] { Rng g{row_seed(j)}; render_row(j, img, g); }));
        for (auto& v : t) { std::sort(v.begin(), v.end()); std::cout << v[2] << ' '; }
        std::cout << '\n';
    } else if (mode == "image") {
        render(img, 1, tbb::auto_partitioner{});
        std::cout << "P3\n" << W << ' ' << H << "\n255\n";
        for (auto const& p : img)
            for (double v : {p.x, p.y, p.z}) std::cout << int(255.999 * std::sqrt(std::clamp(v, 0., .999))) << ' ';
    } else if (mode == "sharing") {
        int const n = int(std::thread::hardware_concurrency());
        long const per = 4'000'000;
        struct alignas(64) Padded { std::atomic<long> v{0}; };
        std::atomic<long> one{0};
        std::vector<std::atomic<long>> packed(n);
        std::vector<Padded> padded(n);
        auto run = [&](auto&& add) {
            return median(5, [&] {
                std::vector<std::jthread> ts;
                for (int k = 0; k < n; ++k) ts.emplace_back([&, k] { for (long i = 0; i < per; ++i) add(k); });
            });
        };
        auto const rel = std::memory_order_relaxed;
        std::cout << "one counter  " << run([&](int) { one.fetch_add(1, rel); }) << " ms\n";
        std::cout << "same line    " << run([&](int k) { packed[k].fetch_add(1, rel); }) << " ms\n";
        std::cout << "own line     " << run([&](int k) { padded[k].v.fetch_add(1, rel); }) << " ms\n";
    } else if (mode == "layout") {
        std::size_t const n = 3840 * 2160;
        struct Px { float r, g, b; };
        std::vector<Px> aos(n, {.25f, .5f, .75f});
        std::vector<float> r(n, .25f), g(n, .5f), b(n, .75f);
        std::vector<float> y(n);
        volatile float sink = 0;
        auto rep = [&](char const* name, auto&& f) { f(); std::cout << name << ' ' << median(21, f) << " ms\n"; };
        rep("AoS three channels", [&] { for (std::size_t i = 0; i < n; ++i) y[i] = .2126f * aos[i].r + .7152f * aos[i].g + .0722f * aos[i].b; sink = y[n / 2]; });
        rep("SoA three channels", [&] { for (std::size_t i = 0; i < n; ++i) y[i] = .2126f * r[i] + .7152f * g[i] + .0722f * b[i]; sink = y[n / 2]; });
        rep("AoS one channel   ", [&] { for (std::size_t i = 0; i < n; ++i) y[i] = 2.f * aos[i].r; sink = y[n / 2]; });
        rep("SoA one channel   ", [&] { for (std::size_t i = 0; i < n; ++i) y[i] = 2.f * r[i]; sink = y[n / 2]; });
    }
}
