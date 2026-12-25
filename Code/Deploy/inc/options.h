/**
 * @file options.h
 * @brief Tùy chọn dòng lệnh.
 *
 * Không có tham số nào: chạy trực tiếp trên router với model có sẵn, bắt gói trên br-lan.
 */
#pragma once
#include <string>

#include "model.h"
#include "pipeline_data.h"

namespace iotguard {

/** @brief Mọi tùy chọn của chương trình, với giá trị mặc định. */
struct Options {
    std::string model;  ///< rỗng = model float32 có sẵn trong chương trình
    ModelOptions model_opt;
    PipelineConfig pl;
    double stats_every = 10;
};

/** @brief In hướng dẫn sử dụng ra stderr. */
void print_usage();
/**
 * @brief Đọc tham số dòng lệnh vào o, rồi chọn chế độ chạy.
 *
 * Không có `--pcap`: chế độ trực tiếp, bật bắt gói (mặc định trên br-lan), đọc conntrack của kernel và follow.
 * @param[in] argc Số tham số, như của main().
 * @param[in] argv Các tham số, như của main(); argv[0] bị bỏ qua.
 * @param[in,out] o Vào: giá trị mặc định; ra: đã thay bằng tham số. Không dùng được nếu trả về false.
 * @return false nếu có `--help`, tham số lạ, giá trị thiếu hoặc sai định dạng, hay các tham số không đi cùng nhau
 *         (`--pcap` với `--iface`/`--ct-live`; `--ct-log` mà không có `--pcap`). Trừ `--help`, lý do được in ra stderr.
 */
bool parse_args(int argc, char** argv, Options& o);

}  // namespace iotguard
