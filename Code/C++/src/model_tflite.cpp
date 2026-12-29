#include "model.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <vector>

#include "tensorflow/lite/interpreter.h"
#include "tensorflow/lite/logger.h"
#include "tensorflow/lite/kernels/register.h"
#include "tensorflow/lite/model.h"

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

class TfliteModel : public Model {
public:
    bool init(const std::string& path, const ModelOptions& opt, std::string& error);
    const char* engine() const override { return "TensorFlow Lite"; }
    bool predict(int n, const float* pcap, const float* ct, float* prob) override;

private:
    bool prepare(int n);

    // Thứ tự khai báo quan trọng: interpreter bị hủy trước model và resolver.
    std::unique_ptr<tflite::MutableOpResolver> resolver_;
    std::unique_ptr<tflite::FlatBufferModel> model_;
    std::unique_ptr<tflite::Interpreter> interp_;
    int in_pcap_ = -1, in_ct_ = -1, out_ = -1;  // chỉ số tensor
    int batch_ = 0;
    Norm norm_pcap_, norm_ct_;
    std::vector<float> buf_;
};

bool TfliteModel::init(const std::string& path, const ModelOptions& opt, std::string& error) {
    auto fail = [&](const std::string& msg) {
        error = msg;
        return false;
    };
    tflite::LoggerOptions::SetMinimumLogSeverity(tflite::TFLITE_LOG_WARNING);
    model_ = tflite::FlatBufferModel::BuildFromFile(path.c_str());
    if (!model_) return fail("không đọc được file mô hình: " + path);

    // BuiltinOpResolver tự gắn delegate XNNPACK (nếu thư viện được build kèm XNNPACK).
    if (opt.use_xnnpack) resolver_ = std::make_unique<tflite::ops::builtin::BuiltinOpResolver>();
    else resolver_ = std::make_unique<tflite::ops::builtin::BuiltinOpResolverWithoutDefaultDelegates>();

    tflite::InterpreterBuilder builder(*model_, *resolver_);
    builder.SetNumThreads(opt.num_threads);
    if (builder(&interp_) != kTfLiteOk || !interp_) return fail("không tạo được interpreter");

    // Tìm hai đầu vào theo tên (serving_default_pcap:0, serving_default_conntrack:0)
    for (int idx : interp_->inputs()) {
        const TfLiteTensor* t = interp_->tensor(idx);
        if (name_has(t, "conntrack")) in_ct_ = idx;
        else if (name_has(t, "pcap")) in_pcap_ = idx;
    }
    if (in_pcap_ < 0 || in_ct_ < 0) {  // dự phòng: đoán theo số đặc trưng
        const auto& in = interp_->inputs();
        if (in.size() != 2) return fail("mô hình phải có đúng 2 đầu vào");
        const TfLiteTensor* t0 = interp_->tensor(in[0]);
        const TfLiteTensor* t1 = interp_->tensor(in[1]);
        const bool first_is_pcap = t0->dims->data[t0->dims->size - 1] > t1->dims->data[t1->dims->size - 1];
        in_pcap_ = first_is_pcap ? in[0] : in[1];
        in_ct_ = first_is_pcap ? in[1] : in[0];
    }
    if (interp_->outputs().size() != 1) return fail("mô hình phải có đúng 1 đầu ra");
    out_ = interp_->outputs()[0];

    const TfLiteTensor* a = interp_->tensor(in_pcap_);
    const TfLiteTensor* b = interp_->tensor(in_ct_);
    const TfLiteTensor* o = interp_->tensor(out_);
    if (a->dims->size != 3 || b->dims->size != 3 || o->dims->size != 2) return fail("kích thước tensor không đúng");
    T_ = a->dims->data[1];
    F_ = a->dims->data[2];
    T_ct_ = b->dims->data[1];
    F_ct_ = b->dims->data[2];
    C_ = o->dims->data[1];

    const auto meta = model_->ReadAllMetadata();
    const auto a_norm = meta.find("norm_pcap"), b_norm = meta.find("norm_conntrack");
    if ((a_norm == meta.end()) != (b_norm == meta.end())) return fail("file mô hình chỉ có μ, σ của một đầu vào");
    if (a_norm != meta.end() && !(norm_pcap_.parse(a_norm->second, F_) && norm_ct_.parse(b_norm->second, F_ct_)))
        return fail("μ, σ ghi trong file mô hình không hợp lệ");

    for (size_t i = 0; i < interp_->tensors_size(); ++i)
        if (interp_->tensor(static_cast<int>(i))->type == kTfLiteInt8) quantized_ = true;

    if (!prepare(1)) return fail("AllocateTensors thất bại");
    return true;
}

bool TfliteModel::prepare(int n) {
    if (n == batch_) return true;
    // Số thiết bị thường ổn định qua từng giây, nên hiếm khi phải cấp phát lại.
    if (interp_->ResizeInputTensor(in_pcap_, {n, T_, F_}) != kTfLiteOk) return false;
    if (interp_->ResizeInputTensor(in_ct_, {n, T_ct_, F_ct_}) != kTfLiteOk) return false;
    if (interp_->AllocateTensors() != kTfLiteOk) return false;
    batch_ = n;
    return true;
}

bool TfliteModel::predict(int n, const float* pcap, const float* ct, float* prob) {
    if (n <= 0) return true;
    if (!prepare(n)) return false;
    const size_t n_pcap = size_t(n) * T_ * F_, n_ct = size_t(n) * T_ct_ * F_ct_;
    if (!write_input(interp_->tensor(in_pcap_), norm_pcap_.apply(pcap, n_pcap, buf_), n_pcap)) return false;
    if (!write_input(interp_->tensor(in_ct_), norm_ct_.apply(ct, n_ct, buf_), n_ct)) return false;
    if (interp_->Invoke() != kTfLiteOk) return false;
    return read_output(interp_->tensor(out_), prob, size_t(n) * C_);
}

}  // namespace

std::unique_ptr<Model> load_tflite(const std::string& path, const ModelOptions& opt, std::string* error) {
    auto m = std::make_unique<TfliteModel>();
    std::string why;
    if (m->init(path, opt, why)) return m;
    if (error) *error = why;
    return nullptr;
}

}  // namespace iotguard
