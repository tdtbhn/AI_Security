#include "model.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <vector>

#include "tensorflow/lite/interpreter.h"
#include "tensorflow/lite/logger.h"
#include "tensorflow/lite/kernels/register.h"
#include "tensorflow/lite/model.h"

// Model mặc định: .incbin chép nguyên file vào chương trình. Căn lề 64 byte vì TFLite đọc trọng số thẳng từ đây.
__asm__(
    ".pushsection .rodata\n"
    ".balign 64\n"
    "iotguard_model_begin:\n"
    ".incbin \"model/holdout_float32.tflite\"\n"
    "iotguard_model_end:\n"
    ".popsection\n"
    ".globl iotguard_model_begin, iotguard_model_end\n");

extern "C" const char iotguard_model_begin[], iotguard_model_end[];

namespace iotguard {
namespace {

bool name_has(const TfLiteTensor* t, const char* key) { return t->name && std::strstr(t->name, key) != nullptr; }

// Ghi float vào tensor đầu vào, tự lượng tử hóa nếu tensor là int8/uint8.
bool write_input(TfLiteTensor* t, const float* src, size_t count) {
    switch (t->type) {
        case kTfLiteFloat32:
            std::memcpy(t->data.f, src, count * sizeof(float));
            return true;
        case kTfLiteInt8:
        case kTfLiteUInt8: {
            const float scale = t->params.scale;
            const int zp = t->params.zero_point;
            const int lo = t->type == kTfLiteInt8 ? -128 : 0, hi = t->type == kTfLiteInt8 ? 127 : 255;
            for (size_t i = 0; i < count; ++i) {
                const int q = std::clamp(static_cast<int>(std::lround(src[i] / scale)) + zp, lo, hi);
                if (t->type == kTfLiteInt8) t->data.int8[i] = static_cast<int8_t>(q);
                else t->data.uint8[i] = static_cast<uint8_t>(q);
            }
            return true;
        }
        default:
            return false;
    }
}

bool read_output(const TfLiteTensor* t, float* dst, size_t count) {
    switch (t->type) {
        case kTfLiteFloat32:
            std::memcpy(dst, t->data.f, count * sizeof(float));
            return true;
        case kTfLiteInt8:
            for (size_t i = 0; i < count; ++i) dst[i] = (t->data.int8[i] - t->params.zero_point) * t->params.scale;
            return true;
        case kTfLiteUInt8:
            for (size_t i = 0; i < count; ++i) dst[i] = (t->data.uint8[i] - t->params.zero_point) * t->params.scale;
            return true;
        default:
            return false;
    }
}

// μ, σ của một đầu vào, do quantize_model.ipynb ghi kèm trong file .tflite. Rỗng: mô hình nhận thẳng đặc trưng thô.
struct Norm {
    std::vector<float> mu, sigma;

    // data: μ của F đặc trưng rồi đến σ, đều là float32.
    bool parse(const std::string& data, int F) {
        const size_t bytes = size_t(F) * sizeof(float);
        if (data.size() != 2 * bytes) return false;
        mu.resize(F);
        sigma.resize(F);
        std::memcpy(mu.data(), data.data(), bytes);
        std::memcpy(sigma.data(), data.data() + bytes, bytes);
        return std::all_of(sigma.begin(), sigma.end(), [](float v) { return v > 0; });
    }

    // Trả về src đã chuẩn hóa (nằm trong buf), hoặc chính src nếu mô hình không cần.
    const float* apply(const float* src, size_t count, std::vector<float>& buf) const {
        if (mu.empty()) return src;
        buf.resize(count);
        for (size_t i = 0, F = mu.size(); i < count; ++i) buf[i] = (src[i] - mu[i % F]) / sigma[i % F];
        return buf.data();
    }
};

}  // namespace

struct Model::Impl {
    // Thứ tự khai báo quan trọng: interpreter bị hủy trước model và resolver.
    std::unique_ptr<tflite::MutableOpResolver> resolver;
    std::unique_ptr<tflite::FlatBufferModel> model;
    std::unique_ptr<tflite::Interpreter> interp;
    int in_pcap = -1, in_ct = -1, out = -1;  // chỉ số tensor
    int batch = 0;
    Norm norm_pcap, norm_ct;
    std::vector<float> buf;

    // Cấp phát lại các tensor cho n cửa sổ. Số thiết bị thường ổn định qua từng giây, nên hiếm khi phải làm.
    bool prepare(int n, int T, int F, int T_ct, int F_ct) {
        if (n == batch) return true;
        batch = 0;  // lỗi giữa chừng thì tensor không còn bộ nhớ: lần sau phải cấp phát lại, dù n bằng số cũ
        if (interp->ResizeInputTensor(in_pcap, {n, T, F}) != kTfLiteOk) return false;
        if (interp->ResizeInputTensor(in_ct, {n, T_ct, F_ct}) != kTfLiteOk) return false;
        if (interp->AllocateTensors() != kTfLiteOk) return false;
        batch = n;
        return true;
    }
};

Model::~Model() = default;

const char* Model::engine() { return "TensorFlow Lite"; }

std::unique_ptr<Model> Model::load(const std::string& path, const ModelOptions& opt, std::string* error) {
    auto fail = [&](const std::string& msg) -> std::unique_ptr<Model> {
        if (error) *error = msg;
        return nullptr;
    };
    tflite::LoggerOptions::SetMinimumLogSeverity(tflite::TFLITE_LOG_WARNING);
    std::unique_ptr<Model> m(new Model());
    m->impl_ = std::make_unique<Impl>();
    Impl& im = *m->impl_;
    const size_t default_size = size_t(iotguard_model_end - iotguard_model_begin);
    im.model = path.empty() ? tflite::FlatBufferModel::BuildFromBuffer(iotguard_model_begin, default_size)
                            : tflite::FlatBufferModel::BuildFromFile(path.c_str());
    if (!im.model) return fail("không đọc được file mô hình: " + path);

    // BuiltinOpResolver tự gắn delegate XNNPACK (nếu thư viện được build kèm XNNPACK).
    if (opt.use_xnnpack) im.resolver = std::make_unique<tflite::ops::builtin::BuiltinOpResolver>();
    else im.resolver = std::make_unique<tflite::ops::builtin::BuiltinOpResolverWithoutDefaultDelegates>();

    tflite::InterpreterBuilder builder(*im.model, *im.resolver);
    builder.SetNumThreads(opt.num_threads);
    if (builder(&im.interp) != kTfLiteOk || !im.interp) return fail("không tạo được interpreter");

    // Tìm hai đầu vào theo tên (serving_default_pcap:0, serving_default_conntrack:0)
    for (int idx : im.interp->inputs()) {
        const TfLiteTensor* t = im.interp->tensor(idx);
        if (name_has(t, "conntrack")) im.in_ct = idx;
        else if (name_has(t, "pcap")) im.in_pcap = idx;
    }
    if (im.in_pcap < 0 || im.in_ct < 0) {  // dự phòng: đoán theo số đặc trưng
        const auto& in = im.interp->inputs();
        if (in.size() != 2) return fail("mô hình phải có đúng 2 đầu vào");
        const TfLiteTensor* t0 = im.interp->tensor(in[0]);
        const TfLiteTensor* t1 = im.interp->tensor(in[1]);
        const bool first_is_pcap = t0->dims->data[t0->dims->size - 1] > t1->dims->data[t1->dims->size - 1];
        im.in_pcap = first_is_pcap ? in[0] : in[1];
        im.in_ct = first_is_pcap ? in[1] : in[0];
    }
    if (im.interp->outputs().size() != 1) return fail("mô hình phải có đúng 1 đầu ra");
    im.out = im.interp->outputs()[0];

    const TfLiteTensor* a = im.interp->tensor(im.in_pcap);
    const TfLiteTensor* b = im.interp->tensor(im.in_ct);
    const TfLiteTensor* o = im.interp->tensor(im.out);
    if (a->dims->size != 3 || b->dims->size != 3 || o->dims->size != 2) return fail("kích thước tensor không đúng");
    m->T_ = a->dims->data[1];
    m->F_ = a->dims->data[2];
    m->T_ct_ = b->dims->data[1];
    m->F_ct_ = b->dims->data[2];
    m->C_ = o->dims->data[1];

    const auto meta = im.model->ReadAllMetadata();
    const auto a_norm = meta.find("norm_pcap"), b_norm = meta.find("norm_conntrack");
    if ((a_norm == meta.end()) != (b_norm == meta.end())) return fail("file mô hình chỉ có μ, σ của một đầu vào");
    if (a_norm != meta.end() &&
        !(im.norm_pcap.parse(a_norm->second, m->F_) && im.norm_ct.parse(b_norm->second, m->F_ct_)))
        return fail("μ, σ ghi trong file mô hình không hợp lệ");

    for (size_t i = 0; i < im.interp->tensors_size(); ++i)
        if (im.interp->tensor(static_cast<int>(i))->type == kTfLiteInt8) m->quantized_ = true;

    if (!im.prepare(1, m->T_, m->F_, m->T_ct_, m->F_ct_)) return fail("AllocateTensors thất bại");
    return m;
}

bool Model::predict(int n, const float* pcap, const float* ct, float* prob) {
    if (n <= 0) return true;
    Impl& im = *impl_;
    if (!im.prepare(n, T_, F_, T_ct_, F_ct_)) return false;
    const size_t n_pcap = size_t(n) * T_ * F_, n_ct = size_t(n) * T_ct_ * F_ct_;
    if (!write_input(im.interp->tensor(im.in_pcap), im.norm_pcap.apply(pcap, n_pcap, im.buf), n_pcap)) return false;
    if (!write_input(im.interp->tensor(im.in_ct), im.norm_ct.apply(ct, n_ct, im.buf), n_ct)) return false;
    if (im.interp->Invoke() != kTfLiteOk) return false;
    return read_output(im.interp->tensor(im.out), prob, size_t(n) * C_);
}

}  // namespace iotguard
