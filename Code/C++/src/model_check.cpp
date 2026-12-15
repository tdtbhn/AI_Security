// model_check: chạy mô hình .tflite trên các cửa sổ đã xuất từ Python và đo tốc độ.
//
//   model_check --model M.tflite --in windows.bin --out probs.bin [--batch 4096] [--threads N]
//   model_check --model M.tflite --in windows.bin --expect probs_python.bin [--labels labels.bin] [--tol 1e-4]
//   model_check --model M.tflite --bench 20000        (đo µs/cửa sổ khi chạy từng cửa sổ, 1 luồng)
//
// Định dạng windows.bin (do scripts/make_test_data.py, scripts/check_model.py ghi):
//   int32 n, T, F, T_ct, F_ct; float32 X[n][T][F]; float32 X_ct[n][T_ct][F_ct]
// probs.bin, --expect: float32 prob[n][C];  --labels: int32 y[n]
// Với --expect: in |Δp| lớn nhất, tỉ lệ cùng argmax; trả mã 1 nếu |Δp| > tol hoặc có argmax khác.
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <string>
#include <vector>

#include "model.h"

using namespace iotguard;

template <class T>
static bool read_all(const std::string& path, std::vector<T>* out) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) { std::perror(path.c_str()); return false; }
    std::fseek(f, 0, SEEK_END);
    const long bytes = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    out->resize(size_t(bytes) / sizeof(T));
    const bool ok = std::fread(out->data(), sizeof(T), out->size(), f) == out->size();
    std::fclose(f);
    return ok;
}

int main(int argc, char** argv) {
    std::string model_path, in_path, out_path, expect_path, labels_path;
    ModelOptions opt;
    int batch = 4096, bench = 0;
    double tol = 1e-4;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto val = [&]() { return i + 1 < argc ? std::string(argv[++i]) : std::string(); };
        if (a == "--model") model_path = val();
        else if (a == "--in") in_path = val();
        else if (a == "--out") out_path = val();
        else if (a == "--expect") expect_path = val();
        else if (a == "--labels") labels_path = val();
        else if (a == "--tol") tol = std::atof(val().c_str());
        else if (a == "--batch") batch = std::atoi(val().c_str());
        else if (a == "--threads") opt.num_threads = std::atoi(val().c_str());
        else if (a == "--no-xnnpack") opt.use_xnnpack = false;
        else if (a == "--bench") bench = std::atoi(val().c_str());
        else { std::fprintf(stderr, "Tùy chọn không hợp lệ: %s\n", a.c_str()); return 2; }
    }
    if (model_path.empty() || (in_path.empty() && bench == 0)) {
        std::fprintf(stderr, "Cách dùng: model_check --model M.tflite (--in W.bin [--out P.bin] [--expect E.bin] | --bench N)\n");
        return 2;
    }
    std::string err;
    auto model = TfliteModel::load(model_path, opt, &err);
    if (!model) { std::fprintf(stderr, "%s\n", err.c_str()); return 1; }
    const int T = model->T(), F = model->F(), Tc = model->T_ct(), Fc = model->F_ct(), C = model->num_classes();
    std::fprintf(stderr, "%s: %s, xnnpack=%d, threads=%d\n", model_path.c_str(), model->is_quantized() ? "int8" : "float32",
                 int(opt.use_xnnpack), opt.num_threads);

    if (bench > 0) {
        // Cửa sổ ngẫu nhiên trong miền giá trị hợp lý; tốc độ không phụ thuộc giá trị
        std::mt19937 rng(1);
        std::uniform_real_distribution<float> u(0.f, 3.f);
        const int pool = 256;
        std::vector<float> a(size_t(pool) * T * F), b(size_t(pool) * Tc * Fc), p(C);
        for (float& x : a) x = u(rng);
        for (float& x : b) x = u(rng);
        for (int i = 0; i < 200; ++i) model->predict(1, a.data(), b.data(), p.data());  // khởi động
        std::vector<double> us(bench);
        for (int i = 0; i < bench; ++i) {
            const int k = i % pool;
            const auto t0 = std::chrono::steady_clock::now();
            model->predict(1, a.data() + size_t(k) * T * F, b.data() + size_t(k) * Tc * Fc, p.data());
            us[i] = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
        }
        std::sort(us.begin(), us.end());
        double mean = 0;
        for (double x : us) mean += x;
        mean /= bench;
        std::printf("bench batch=1: trung bình %.1f µs, trung vị %.1f µs, p99 %.1f µs (%d lần)\n", mean, us[bench / 2],
                    us[size_t(bench * 0.99)], bench);
        // Một giây có nhiều thiết bị: chạy cả lô 32 cửa sổ một lần
        for (int nb : {8, 32}) {
            const int reps = std::max(1, bench / nb);
            const auto t0 = std::chrono::steady_clock::now();
            std::vector<float> pb(size_t(nb) * C);
            for (int i = 0; i < reps; ++i) model->predict(nb, a.data(), b.data(), pb.data());
            const double t = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
            std::printf("bench batch=%d: %.1f µs mỗi lô, %.1f µs mỗi cửa sổ\n", nb, t / reps, t / reps / nb);
        }
        if (in_path.empty()) return 0;
    }

    FILE* f = std::fopen(in_path.c_str(), "rb");
    if (!f) { std::perror(in_path.c_str()); return 1; }
    int32_t hdr[5];
    if (std::fread(hdr, sizeof(int32_t), 5, f) != 5) { std::fprintf(stderr, "File hỏng\n"); return 1; }
    const int n = hdr[0];
    if (hdr[1] != T || hdr[2] != F || hdr[3] != Tc || hdr[4] != Fc) {
        std::fprintf(stderr, "Kích thước cửa sổ trong file (%d,%d,%d,%d) khác mô hình (%d,%d,%d,%d)\n", hdr[1], hdr[2],
                     hdr[3], hdr[4], T, F, Tc, Fc);
        return 1;
    }
    std::vector<float> X(size_t(n) * T * F), Xc(size_t(n) * Tc * Fc), P(size_t(n) * C);
    if (std::fread(X.data(), sizeof(float), X.size(), f) != X.size() ||
        std::fread(Xc.data(), sizeof(float), Xc.size(), f) != Xc.size()) {
        std::fprintf(stderr, "File bị thiếu dữ liệu\n");
        return 1;
    }
    std::fclose(f);

    const auto t0 = std::chrono::steady_clock::now();
    for (int s = 0; s < n; s += batch) {
        const int m = std::min(batch, n - s);
        if (!model->predict(m, X.data() + size_t(s) * T * F, Xc.data() + size_t(s) * Tc * Fc, P.data() + size_t(s) * C)) {
            std::fprintf(stderr, "TFLite lỗi ở lô bắt đầu từ %d\n", s);
            return 1;
        }
    }
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    std::fprintf(stderr, "%d cửa sổ trong %.0f ms (%.1f µs mỗi cửa sổ, lô %d)\n", n, ms, 1000.0 * ms / n, batch);

    if (!out_path.empty()) {
        FILE* g = std::fopen(out_path.c_str(), "wb");
        if (!g) { std::perror(out_path.c_str()); return 1; }
        std::fwrite(P.data(), sizeof(float), P.size(), g);
        std::fclose(g);
    }
    if (expect_path.empty()) return 0;

    std::vector<float> E;
    if (!read_all(expect_path, &E) || E.size() != P.size()) {
        std::fprintf(stderr, "%s: cần đúng %zu số float32\n", expect_path.c_str(), P.size());
        return 1;
    }
    std::vector<int32_t> y;
    if (!labels_path.empty() && (!read_all(labels_path, &y) || y.size() != size_t(n))) {
        std::fprintf(stderr, "%s: cần đúng %d số int32\n", labels_path.c_str(), n);
        return 1;
    }
    auto argmax = [&](const float* p) { return int(std::max_element(p, p + C) - p); };
    double dmax = 0, dsum = 0;
    int differ = 0, right_cpp = 0, right_py = 0;
    for (int i = 0; i < n; ++i) {
        const float *p = &P[size_t(i) * C], *e = &E[size_t(i) * C];
        for (int c = 0; c < C; ++c) {
            const double d = std::fabs(double(p[c]) - e[c]);
            dmax = std::max(dmax, d);
            dsum += d;
        }
        differ += argmax(p) != argmax(e);
        if (!y.empty()) { right_cpp += argmax(p) == y[i]; right_py += argmax(e) == y[i]; }
    }
    std::printf("so với %s: |Δp| lớn nhất %.2e, trung bình %.2e; %d/%d cửa sổ khác argmax\n", expect_path.c_str(), dmax,
                dsum / (double(n) * C), differ, n);
    if (!y.empty())
        std::printf("độ chính xác so với nhãn: C++ %.4f, Python %.4f\n", double(right_cpp) / n, double(right_py) / n);
    const bool ok = dmax <= tol && differ == 0;
    std::printf("%s (ngưỡng |Δp| %.0e)\n", ok ? "KHỚP" : "KHÔNG KHỚP", tol);
    return ok ? 0 : 1;
}
