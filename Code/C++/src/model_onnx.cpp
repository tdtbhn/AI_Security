#include "model.h"

#include <vector>

#include "onnxruntime_cxx_api.h"
#include "onnxruntime_session_options_config_keys.h"

namespace iotguard {
namespace {

class OnnxModel : public Model {
public:
    bool init(const std::string& path, const ModelOptions& opt, std::string& error);
    const char* engine() const override { return "ONNX Runtime"; }
    bool predict(int n, const float* pcap, const float* ct, float* prob) override;

private:
    Ort::Env env_{ORT_LOGGING_LEVEL_ERROR, "iot_guard"};  // khai báo trước: phải sống lâu hơn session
    Ort::Session session_{nullptr};
    Ort::MemoryInfo mem_ = Ort::MemoryInfo::CreateCpu(OrtDeviceAllocator, OrtMemTypeDefault);
    std::string out_;
};

bool OnnxModel::init(const std::string& path, const ModelOptions& opt, std::string& error) {
    auto fail = [&](const std::string& msg) {
        error = msg;
        return false;
    };
    Ort::SessionOptions so;
    so.SetIntraOpNumThreads(opt.num_threads);
    so.AddConfigEntry(kOrtSessionOptionsConfigAllowIntraOpSpinning, "0");  // luồng phụ ngủ khi rảnh, không quay vòng
    session_ = Ort::Session(env_, path.c_str(), so);

    if (session_.GetInputCount() != 2) return fail("mô hình phải có đúng 2 đầu vào");
    if (session_.GetOutputCount() != 1) return fail("mô hình phải có đúng 1 đầu ra");
    Ort::AllocatorWithDefaultOptions alloc;
    for (size_t i = 0; i < 2; ++i) {
        const std::string name = session_.GetInputNameAllocated(i, alloc).get();
        const Ort::TypeInfo type = session_.GetInputTypeInfo(i);
        const auto info = type.GetTensorTypeAndShapeInfo();
        const std::vector<int64_t> dims = info.GetShape();
        if (dims.size() != 3 || info.GetElementType() != ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT)
            return fail("đầu vào " + name + " phải là float32, 3 chiều");
        if (name == "pcap") {
            T_ = static_cast<int>(dims[1]);
            F_ = static_cast<int>(dims[2]);
        } else if (name == "conntrack") {
            T_ct_ = static_cast<int>(dims[1]);
            F_ct_ = static_cast<int>(dims[2]);
        }
    }
    if (F_ <= 0 || F_ct_ <= 0) return fail("mô hình phải có hai đầu vào tên pcap và conntrack");
    out_ = session_.GetOutputNameAllocated(0, alloc).get();
    const Ort::TypeInfo type = session_.GetOutputTypeInfo(0);
    const std::vector<int64_t> dims = type.GetTensorTypeAndShapeInfo().GetShape();
    if (dims.size() != 2) return fail("kích thước đầu ra không đúng");
    C_ = static_cast<int>(dims[1]);
    return true;
}

bool OnnxModel::predict(int n, const float* pcap, const float* ct, float* prob) {
    if (n <= 0) return true;
    const int64_t pcap_dims[] = {n, T_, F_}, ct_dims[] = {n, T_ct_, F_ct_}, prob_dims[] = {n, C_};
    try {
        // Đọc và ghi thẳng vào bộ nhớ của bên gọi. API nhận con trỏ không const, dù đầu vào chỉ được đọc.
        const Ort::Value in[] = {
            Ort::Value::CreateTensor<float>(mem_, const_cast<float*>(pcap), size_t(n) * T_ * F_, pcap_dims, 3),
            Ort::Value::CreateTensor<float>(mem_, const_cast<float*>(ct), size_t(n) * T_ct_ * F_ct_, ct_dims, 3)};
        Ort::Value out = Ort::Value::CreateTensor<float>(mem_, prob, size_t(n) * C_, prob_dims, 2);
        const char* in_names[] = {"pcap", "conntrack"};
        const char* out_name = out_.c_str();
        session_.Run(Ort::RunOptions{nullptr}, in_names, in, 2, &out_name, &out, 1);
        return true;
    } catch (const Ort::Exception&) {
        return false;
    }
}

}  // namespace

std::unique_ptr<Model> load_onnx(const std::string& path, const ModelOptions& opt, std::string* error) {
    std::string why;
    try {
        auto m = std::make_unique<OnnxModel>();
        if (m->init(path, opt, why)) return m;
    } catch (const Ort::Exception& e) {
        why = "không nạp được mô hình " + path + ": " + e.what();
    }
    if (error) *error = why;
    return nullptr;
}

}  // namespace iotguard
