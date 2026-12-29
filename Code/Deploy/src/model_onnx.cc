#include "model.h"

#include <vector>

#include "onnxruntime_cxx_api.h"
#include "onnxruntime_session_options_config_keys.h"

// Model mặc định: .incbin chép nguyên file vào chương trình
__asm__(
    ".pushsection .rodata\n"
    ".balign 64\n"
    "iotguard_model_begin:\n"
    ".incbin \"model/holdout_float32.onnx\"\n"
    "iotguard_model_end:\n"
    ".popsection\n"
    ".globl iotguard_model_begin, iotguard_model_end\n");

extern "C" const char iotguard_model_begin[], iotguard_model_end[];

namespace iotguard {

struct Model::Impl {
    Ort::Env env{ORT_LOGGING_LEVEL_ERROR, "iot_guard"};  // khai báo trước: phải sống lâu hơn session
    Ort::Session session{nullptr};
    Ort::MemoryInfo mem = Ort::MemoryInfo::CreateCpu(OrtDeviceAllocator, OrtMemTypeDefault);
    std::string out;  // tên đầu ra
};

Model::~Model() = default;

const char* Model::engine() { return "ONNX Runtime"; }

std::unique_ptr<Model> Model::load(const std::string& path, const ModelOptions& opt, std::string* error) {
    auto fail = [&](const std::string& msg) -> std::unique_ptr<Model> {
        if (error) *error = msg;
        return nullptr;
    };
    try {
        std::unique_ptr<Model> m(new Model());
        m->impl_ = std::make_unique<Impl>();
        Impl& im = *m->impl_;
        Ort::SessionOptions so;
        so.SetIntraOpNumThreads(opt.num_threads);
        so.AddConfigEntry(kOrtSessionOptionsConfigAllowIntraOpSpinning, "0");  // luồng phụ ngủ khi rảnh, không quay vòng
        const size_t default_size = size_t(iotguard_model_end - iotguard_model_begin);
        im.session = path.empty() ? Ort::Session(im.env, iotguard_model_begin, default_size, so)
                                  : Ort::Session(im.env, path.c_str(), so);

        if (im.session.GetInputCount() != 2) return fail("mô hình phải có đúng 2 đầu vào");
        if (im.session.GetOutputCount() != 1) return fail("mô hình phải có đúng 1 đầu ra");
        Ort::AllocatorWithDefaultOptions alloc;
        for (size_t i = 0; i < 2; ++i) {
            const std::string name = im.session.GetInputNameAllocated(i, alloc).get();
            const Ort::TypeInfo type = im.session.GetInputTypeInfo(i);
            const auto info = type.GetTensorTypeAndShapeInfo();
            const std::vector<int64_t> dims = info.GetShape();
            if (dims.size() != 3 || info.GetElementType() != ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT)
                return fail("đầu vào " + name + " phải là float32, 3 chiều");
            if (name == "pcap") {
                m->T_ = int(dims[1]);
                m->F_ = int(dims[2]);
            } else if (name == "conntrack") {
                m->T_ct_ = int(dims[1]);
                m->F_ct_ = int(dims[2]);
            }
        }
        if (m->T_ <= 0 || m->F_ <= 0 || m->T_ct_ <= 0 || m->F_ct_ <= 0)
            return fail("mô hình phải có hai đầu vào tên pcap và conntrack, với số giây và số đặc trưng cố định");
        im.out = im.session.GetOutputNameAllocated(0, alloc).get();
        const Ort::TypeInfo type = im.session.GetOutputTypeInfo(0);
        const std::vector<int64_t> dims = type.GetTensorTypeAndShapeInfo().GetShape();
        if (dims.size() != 2) return fail("kích thước đầu ra không đúng");
        m->C_ = int(dims[1]);
        return m;
    } catch (const Ort::Exception& e) {
        return fail("không nạp được mô hình " + path + ": " + e.what());
    }
}

bool Model::predict(int n, const float* pcap, const float* ct, float* prob) {
    if (n <= 0) return true;
    const int64_t pcap_dims[] = {n, T_, F_}, ct_dims[] = {n, T_ct_, F_ct_}, prob_dims[] = {n, C_};
    try {
        // Đọc và ghi thẳng vào bộ nhớ của bên gọi. API nhận con trỏ không const, dù đầu vào chỉ được đọc.
        const Ort::Value in[] = {
            Ort::Value::CreateTensor<float>(impl_->mem, const_cast<float*>(pcap), size_t(n) * T_ * F_, pcap_dims, 3),
            Ort::Value::CreateTensor<float>(impl_->mem, const_cast<float*>(ct), size_t(n) * T_ct_ * F_ct_, ct_dims, 3)};
        Ort::Value out = Ort::Value::CreateTensor<float>(impl_->mem, prob, size_t(n) * C_, prob_dims, 2);
        const char* in_names[] = {"pcap", "conntrack"};
        const char* out_name = impl_->out.c_str();
        impl_->session.Run(Ort::RunOptions{nullptr}, in_names, in, 2, &out_name, &out, 1);
        return true;
    } catch (const Ort::Exception&) {
        return false;
    }
}

}  // namespace iotguard
