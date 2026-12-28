#include "model.h"

namespace iotguard {

std::unique_ptr<Model> Model::load(const std::string& path, const ModelOptions& opt, std::string* error) {
    const std::string ext = ".onnx";
    const bool onnx = path.size() >= ext.size() && path.compare(path.size() - ext.size(), ext.size(), ext) == 0;
    if (!onnx) return load_tflite(path, opt, error);
#ifdef IOTGUARD_ONNX
    return load_onnx(path, opt, error);
#else
    if (error) *error = "chương trình được build không kèm ONNX Runtime, chỉ chạy được file .tflite";
    return nullptr;
#endif
}

}  // namespace iotguard
