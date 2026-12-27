/**
 * @file psamp.hpp
 * @brief The export of the packets in PSAMP (RFC 5476, RFC 5477), and its receiver.
 *
 * PSAMP reports individual packets rather than flows, in the framing of IPFIX
 * (RFC 7011). The message of softflowd carries one captured packet: its
 * position in the sequence of sampled packets, its capture time, the number of
 * octets of the frame that are exported and the frame itself, in a record of
 * fixed size so that every data message has the size of a full export packet.
 *
 * @original psamp.c, psamp.h.
 */
#ifndef SOFTFLOWD_CPP_PSAMP_HPP
#define SOFTFLOWD_CPP_PSAMP_HPP

#include <string>
#include "softflowd_cpp/collector.hpp"
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "softflowd_cpp/export_common.hpp"
#include "softflowd_cpp/softflowd.hpp"

namespace softflowd_cpp {

/**
 * @brief The Template ID of the template of the PSAMP data messages.
 *
 * @original PSAMP_SOFTFLOWD_TEMPLATE_ID.
 */
inline constexpr std::uint16_t kPsampTemplateId = 3072;

/**
 * @brief The default size in octets of every data message.
 *
 * --max-l4-payload-size changes it at run time.
 *
 * @original IPFIX_SOFTFLOWD_MAX_L4_PAYLOAD_SIZE.
 */
inline constexpr std::size_t kPsampMessageSize = kIpfixMaxL4PayloadSize;
/** @brief The size in octets of the fields that precede the frame section. */
inline constexpr std::size_t kPsampFixedFieldsSize = 8 + 8 + 2;
/**
 * @brief The size in octets of the frame section: what is left of a message
 * of @p message_size octets after the IPFIX header, the set header and the
 * fields that precede it.
 *
 * @param message_size The size in octets of the data message.
 * @return The size in octets of the frame section.
 *
 * @original PSAMP_DATALINKFRAME_SIZE.
 */
constexpr std::size_t
psamp_frame_section_size (std::size_t message_size) noexcept {
  return message_size - 16 - 4 - kPsampFixedFieldsSize;
}
/** @brief The size in octets of the frame section of a message of the default size. */
inline constexpr std::size_t kPsampFrameSectionSize =
  psamp_frame_section_size (kPsampMessageSize);

/**
 * @brief The number of data messages after which the template is sent again.
 *
 * @original IPFIX_DEFAULT_TEMPLATE_INTERVAL, in data messages.
 */
inline constexpr std::uint32_t kPsampTemplateResendInterval = 16;

/** @brief One captured packet to be exported, starting at the link layer. */
struct PsampSample {
  std::span<const std::uint8_t> frame;                ///< The captured bytes (caplen).
  std::chrono::system_clock::time_point observed_at;  ///< The capture time.
  std::uint64_t sequence_id{0};                       ///< The number of sampled packets so far.
};

/** @brief Builds the PSAMP messages for the sampled packets. */
class PsampExporter {
public:
  /**
   * @brief Creates an exporter.
   * @param observation_domain_id The Observation Domain ID of the messages.
   */
  explicit PsampExporter (std::uint32_t observation_domain_id = 0)
      : observation_domain_id_ (observation_domain_id) {
  }

  /**
   * @brief Sets the L4 payload size of the data messages (--max-l4-payload-size).
   *
   * @param size The size in octets, from kIpfixMinL4PayloadSize to
   * kIpfixLimitL4PayloadSize. The default is kPsampMessageSize.
   *
   * @original ipfix_set_max_l4_payload_size().
   */
  void
  set_max_l4_payload_size (std::size_t size) noexcept {
    max_l4_payload_size_ = size;
  }

  /**
   * @brief Time until the templates are old enough to be sent again.
   *
   * @return Nothing if none was sent yet or the time condition is disabled.
   */
  std::optional<std::chrono::milliseconds>
  template_wait () const noexcept {
    if (template_refresh_time_.count() == 0 || !initial_done_) {
      return std::nullopt;
    }
    const auto left = std::chrono::ceil<std::chrono::milliseconds> (
      template_sent_ + template_refresh_time_ - std::chrono::steady_clock::now());
    return std::max (left, std::chrono::milliseconds (0));
  }

  /**
   * @brief Builds the template messages alone, to send them when there is no
   * data.
   *
   * @param export_time Export time of the message.
   * @return The template messages.
   */
  [[nodiscard]] std::vector<std::vector<std::uint8_t>>
  build_template_packets (std::chrono::system_clock::time_point export_time) {
    std::vector<std::vector<std::uint8_t>> packets;
    add_template (export_time, packets, nullptr);
    return packets;
  }

  /**
   * @brief Sets how often the templates are sent before the first data.
   *
   * @param count Template messages (--template-initial-count); 0 keeps the
   * default of 1, which sends the templates once.
   */
  void
  set_template_initial_count (std::uint32_t count) noexcept {
    if (count != 0) {
      template_initial_count_ = count;
    }
  }

  /**
   * @brief Sets when the template is sent again.
   *
   * @param packets Data messages between templates; 0 keeps the default.
   * @param seconds Seconds after which it is sent again with data; 0 disables.
   */
  void
  set_template_refresh (std::uint32_t packets, std::uint32_t seconds) noexcept {
    if (packets != 0) {
      template_refresh_packets_ = packets;
    }
    template_refresh_time_ = std::chrono::seconds (seconds);
  }

  /**
   * @brief Builds the messages to send for one sampled packet.
   *
   * The template message comes first when it is due, followed by the data
   * message.
   *
   * @param sample The packet.
   * @param wall_now The current wall clock time.
   * @param adjust_time Use the capture time of the packet, and not
   *        @p wall_now, as the export time.
   * @param template_only_packets When not null, the index of the template
   *        message is added to it, as that message goes to every destination.
   * @return The messages, in the order to send them.
   *
   * @original send_psamp().
   */
  std::vector<std::vector<std::uint8_t>>
  build_packets (const PsampSample &sample,
                 std::chrono::system_clock::time_point wall_now,
                 bool adjust_time,
                 std::vector<std::size_t> *template_only_packets = nullptr);

  /**
   * @brief The IPFIX sequence number of the next message: the number of data
   * messages built so far.
   * @return The sequence number.
   */
  std::uint32_t
  sequence () const noexcept {
    return sequence_;
  }

private:
  /** @brief Appends the template messages and restarts the refresh counters. */
  void
  add_template (std::chrono::system_clock::time_point export_time,
                std::vector<std::vector<std::uint8_t>> &packets,
                std::vector<std::size_t> *template_only_packets);

  /**
   * @brief Writes the IPFIX message header.
   * @param writer The buffer of the message.
   * @param length The length of the whole message in octets.
   * @param export_time The export time.
   */
  void
  write_header (ByteWriter &writer, std::uint16_t length,
                std::chrono::system_clock::time_point export_time) const;

  std::uint32_t observation_domain_id_;  ///< The Observation Domain ID.
  std::size_t max_l4_payload_size_{kPsampMessageSize};  ///< The L4 payload size of the data messages.
  std::uint32_t sequence_{0};            ///< The sequence number of the next message.
  /// Data messages until the template is sent again: -1 = never, 0 or less = with the next message.
  std::int64_t messages_until_template_{-1};
  std::uint32_t template_initial_count_{1};  ///< Template messages before the first data.
  bool initial_done_{false};                 ///< The first templates were built.
  std::uint32_t template_refresh_packets_{kPsampTemplateResendInterval};  ///< Data messages between templates.
  std::chrono::seconds template_refresh_time_{0};        ///< Time between templates; 0 = not used.
  std::chrono::steady_clock::time_point template_sent_{};  ///< When the template was sent.
};

/** @brief A packet that was received in a PSAMP message of softflowd. */
struct PsampFrame {
  std::vector<std::uint8_t> frame;                    ///< The frame, cut at what was received.
  std::uint32_t original_length{0};                   ///< sectionExportedOctets or dataLinkFrameSize.
  std::chrono::system_clock::time_point observed_at;  ///< The capture time.
};

/** @brief What one received datagram holds. */
struct PsampInput {
  std::vector<PsampFrame> frames;        ///< Frames to feed to flow tracking.
  std::optional<std::string> discarded;  ///< Why the message was discarded.
  std::optional<std::string> gap;        ///< A sequence gap before the message.
};

/**
 * @brief Decodes the UDP payloads of -R with the templates of their senders
 * (RFC 7011 section 8), so that the frames can be fed to flow tracking.
 *
 * Every IPFIX data record with a dataLinkFrameSection is used; the frame is
 * taken to be Ethernet. Records that arrive before their template are dropped.
 *
 * @original recv_psamp().
 */
class PsampReceiver {
public:
  PsampReceiver ();

  /**
   * @brief Decodes one datagram.
   *
   * @param data The payload of the UDP datagram.
   * @param address The sender's address, as text.
   * @param port The sender's port.
   * @return The frames, or why the message was discarded.
   */
  PsampInput
  receive (std::span<const std::uint8_t> data, const std::string &address,
           std::uint16_t port);

private:
  CollectorDecoder decoder_;
  SequenceTracker sequences_;
  std::vector<PsampFrame> frames_;
};

}  // namespace softflowd_cpp

#endif  // SOFTFLOWD_CPP_PSAMP_HPP
