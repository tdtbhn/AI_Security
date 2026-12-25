#include "model.h"

#include <algorithm>
#include <cmath>
#include <cstring>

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

}  // namespace

struct TfliteModel::Impl {
    // Thứ tự khai báo quan trọng: interpreter bị hủy trước model và resolver.
    std::unique_ptr<tflite::MutableOpResolver> resolver;
    std::unique_ptr<tflite::FlatBufferModel> model;
    std::unique_ptr<tflite::Interpreter> interp;
};

TfliteModel::~TfliteModel() = default;

std::unique_ptr<TfliteModel> TfliteModel::load(const std::string& path, const ModelOptions& opt, std::string* error) {
    auto fail = [&](const std::string& msg) -> std::unique_ptr<TfliteModel> {
        if (error) *error = msg;
        return nullptr;
    };
    tflite::LoggerOptions::SetMinimumLogSeverity(tflite::TFLITE_LOG_WARNING);
    std::unique_ptr<TfliteModel> m(new TfliteModel());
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
        if (name_has(t, "conntrack")) m->in_ct_ = idx;
        else if (name_has(t, "pcap")) m->in_pcap_ = idx;
    }
    if (m->in_pcap_ < 0 || m->in_ct_ < 0) {  // dự phòng: đoán theo số đặc trưng
        const auto& in = im.interp->inputs();
        if (in.size() != 2) return fail("mô hình phải có đúng 2 đầu vào");
        const TfLiteTensor* t0 = im.interp->tensor(in[0]);
        const TfLiteTensor* t1 = im.interp->tensor(in[1]);
        const bool first_is_pcap = t0->dims->data[t0->dims->size - 1] > t1->dims->data[t1->dims->size - 1];
        m->in_pcap_ = first_is_pcap ? in[0] : in[1];
        m->in_ct_ = first_is_pcap ? in[1] : in[0];
    }
    if (im.interp->outputs().size() != 1) return fail("mô hình phải có đúng 1 đầu ra");
    m->out_ = im.interp->outputs()[0];

    const TfLiteTensor* a = im.interp->tensor(m->in_pcap_);
    const TfLiteTensor* b = im.interp->tensor(m->in_ct_);
    const TfLiteTensor* o = im.interp->tensor(m->out_);
    if (a->dims->size != 3 || b->dims->size != 3 || o->dims->size != 2) return fail("kích thước tensor không đúng");
    m->T_ = a->dims->data[1];
    m->F_ = a->dims->data[2];
    m->T_ct_ = b->dims->data[1];
    m->F_ct_ = b->dims->data[2];
    m->C_ = o->dims->data[1];

    for (size_t i = 0; i < im.interp->tensors_size(); ++i)
        if (im.interp->tensor(static_cast<int>(i))->type == kTfLiteInt8) m->quantized_ = true;

    if (!m->prepare(1)) return fail("AllocateTensors thất bại");
    return m;
}

bool TfliteModel::prepare(int n) {
    if (n == batch_) return true;
    // Số thiết bị thường ổn định qua từng giây, nên hiếm khi phải cấp phát lại.
    batch_ = 0;  // lỗi giữa chừng thì tensor không còn bộ nhớ: lần sau phải cấp phát lại, dù n bằng số cũ
    if (impl_->interp->ResizeInputTensor(in_pcap_, {n, T_, F_}) != kTfLiteOk) return false;
    if (impl_->interp->ResizeInputTensor(in_ct_, {n, T_ct_, F_ct_}) != kTfLiteOk) return false;
    if (impl_->interp->AllocateTensors() != kTfLiteOk) return false;
    batch_ = n;
    return true;
}

bool TfliteModel::predict(int n, const float* pcap, const float* ct, float* prob) {
    if (n <= 0) return true;
    if (!prepare(n)) return false;
    if (!write_input(impl_->interp->tensor(in_pcap_), pcap, size_t(n) * T_ * F_)) return false;
    if (!write_input(impl_->interp->tensor(in_ct_), ct, size_t(n) * T_ct_ * F_ct_)) return false;
    if (impl_->interp->Invoke() != kTfLiteOk) return false;
    return read_output(impl_->interp->tensor(out_), prob, size_t(n) * C_);
}

}  // namespace iotguard
