// Original files: psamp.c, psamp.h
#include "softflowd_cpp/psamp.hpp"

#include <algorithm>
#include <array>

namespace softflowd_cpp {

namespace {

/**
 * @brief A field of the PSAMP template: the IPFIX information element and its length.
 */
struct FieldSpec {
  std::uint16_t id;      ///< The ID of the IPFIX information element.
  std::uint16_t length;  ///< The length of the field in bytes.
};
/**
 * @brief The fields of the PSAMP template, in the order of the data record.
 *
 * They are selectionSequenceId (301, 8 bytes), observationTimeMicroseconds (324, 8 bytes), sectionExportedOctets (410, 2 bytes) and dataLinkFrameSection (315, the size of the frame section).
 *
 * @param frame_section_size The size in octets of the frame section.
 * @return The fields.
 *
 * @original field_psamp[] -- selectionSequenceId, observationTimeMicroseconds,
 * sectionExportedOctets and dataLinkFrameSection, and their IPFIX IDs.
 */
std::array<FieldSpec, 4>
psamp_fields (std::size_t frame_section_size) {
  return {{
    {301, 8},
    {324, 8},
    {410, 2},
    {315, static_cast<std::uint16_t> (frame_section_size)},
  }};
}
constexpr std::uint16_t kIpfixTemplateSetId = 2;  ///< The set ID of a template set in IPFIX.
constexpr std::size_t kHeaderSize = 16;           ///< The size of the IPFIX message header in bytes.
constexpr std::size_t kSetHeaderSize = 4;         ///< The size of the header of a set in bytes.

}  // namespace

void
PsampExporter::write_header (
  ByteWriter &writer, std::uint16_t length,
  std::chrono::system_clock::time_point export_time) const {
  writer.put_u16 (10);  // PSAMP uses IPFIX
  writer.put_u16 (length);
  writer.put_u32 (static_cast<std::uint32_t> (
    std::chrono::system_clock::to_time_t (export_time)));
  writer.put_u32 (sequence_);
  writer.put_u32 (observation_domain_id_);
}

void
PsampExporter::add_template (std::chrono::system_clock::time_point export_time,
                             std::vector<std::vector<std::uint8_t>> &packets,
                             std::vector<std::size_t> *template_only_packets) {
  const auto kFields =
    psamp_fields (psamp_frame_section_size (max_l4_payload_size_));
  template_sent_ = std::chrono::steady_clock::now();
  ByteWriter body;
  body.put_u16 (kIpfixTemplateSetId);
  body.put_u16 (static_cast<std::uint16_t> (
    kSetHeaderSize + 4 + 4 * std::size (kFields)));
  body.put_u16 (kPsampTemplateId);
  body.put_u16 (static_cast<std::uint16_t> (std::size (kFields)));
  for (const auto &f : kFields) {
    body.put_u16 (f.id);
    body.put_u16 (f.length);
  }
  ByteWriter message;
  write_header (message, static_cast<std::uint16_t> (kHeaderSize + body.size()),
                export_time);
  message.put_bytes (body.bytes());
  const std::uint32_t copies = initial_done_ ? 1 : template_initial_count_;
  initial_done_ = true;
  const auto template_message = message.take();
  for (std::uint32_t copy = 0; copy < copies; ++copy) {
    if (template_only_packets != nullptr) {
      template_only_packets->push_back (packets.size());
    }
    packets.push_back (template_message);
  }
  messages_until_template_ = template_refresh_packets_;
}

std::vector<std::vector<std::uint8_t>>
PsampExporter::build_packets (
  const PsampSample &sample, std::chrono::system_clock::time_point wall_now,
  bool adjust_time, std::vector<std::size_t> *template_only_packets) {
  std::vector<std::vector<std::uint8_t>> packets;
  const auto export_time = adjust_time ? sample.observed_at : wall_now;
  const std::size_t frame_section_size = psamp_frame_section_size (max_l4_payload_size_);

  const bool expired =
    template_refresh_time_.count() != 0 &&
    std::chrono::steady_clock::now() - template_sent_ >= template_refresh_time_;
  if (messages_until_template_ <= 0 || expired) {
    add_template (export_time, packets, template_only_packets);
  }

  // The data message always has the size of a full export packet: the
  // frame section is padded with zeroes.
  const std::size_t copy_size = std::min (sample.frame.size(), frame_section_size);
  ByteWriter message;
  write_header (message, static_cast<std::uint16_t> (max_l4_payload_size_), export_time);
  message.put_u16 (kPsampTemplateId);
  message.put_u16 (static_cast<std::uint16_t> (max_l4_payload_size_ - kHeaderSize));
  message.put_u64 (sample.sequence_id);
  const auto us = std::chrono::duration_cast<std::chrono::microseconds> (
    sample.observed_at.time_since_epoch());
  // RFC 7011 section 6.1.9: observationTimeMicroseconds.
  message.put_u64 (unix_us_to_ntp64 (static_cast<std::uint64_t> (
                     std::max<std::int64_t> (0, us.count()))) &
                   ~std::uint64_t{0x7ff});
  message.put_u16 (static_cast<std::uint16_t> (copy_size));
  message.put_bytes (sample.frame.first (copy_size));
  for (std::size_t i = message.size(); i < max_l4_payload_size_; ++i) {
    message.put_u8 (0);
  }
  packets.push_back (message.take());

  --messages_until_template_;
  ++sequence_;
  return packets;
}

std::optional<PsampFrame>
decode_psamp_message (std::span<const std::uint8_t> data) {
  constexpr std::size_t kMinimum = kHeaderSize + kSetHeaderSize + kPsampFixedFieldsSize;
  if (data.size() < kMinimum) {
    return std::nullopt;
  }
  const auto u16 = [&] (std::size_t off) {
    return static_cast<std::uint16_t> ((data[off] << 8) | data[off + 1]);
  };
  if (u16 (0) != 10) {
    return std::nullopt;
  }
  // RFC 7011 section 9.1: discard a malformed message.  The message has to be
  // in the datagram, and the set in the message.
  const std::size_t message_end = u16 (2);
  const std::size_t set_length = u16 (kHeaderSize + 2);
  const std::size_t set_end = kHeaderSize + set_length;
  if (message_end > data.size() || set_end > message_end ||
      set_length < kSetHeaderSize) {
    return std::nullopt;
  }
  if (u16 (kHeaderSize) != kPsampTemplateId) {
    return std::nullopt;  // only the data records of softflowd are decoded
  }
  if (set_end < kMinimum) {
    return std::nullopt;  // the set does not hold the fixed fields
  }
  std::size_t offset = kHeaderSize + kSetHeaderSize + 8;  // selectionSequenceId is not used
  std::uint64_t ntp = 0;
  for (std::size_t i = 0; i < 8; ++i) {
    ntp = (ntp << 8) | data[offset + i];
  }
  offset += 8;
  PsampFrame out;
  out.observed_at = std::chrono::system_clock::time_point (
    std::chrono::microseconds (static_cast<std::int64_t> (ntp64_to_unix_us (ntp))));
  out.original_length = u16 (offset);
  offset += 2;
  // The frame section cannot be longer than the set.
  const std::size_t caplen = std::min<std::size_t> (out.original_length, set_end - offset);
  out.frame.assign (data.begin() + static_cast<std::ptrdiff_t> (offset),
                    data.begin() + static_cast<std::ptrdiff_t> (offset + caplen));
  return out;
}

}  // namespace softflowd_cpp
