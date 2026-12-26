// Original files: softflowd_collector.c
/**
 * @file softflowd_collector.cpp
 * @brief softflowd_collector+, the flow collector: it prints the NetFlow v1, v5,
 *   v9 and IPFIX flows that arrive on a UDP port, as CSV or with -t as the
 *   text lines of collector.pl. See collector.hpp for the decoder.
 *
 * @original softflowd_collector.c (main()).
 */
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>

#include <getopt.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <span>
#include <string>
#include <tuple>

#include "softflowd_cpp/collector.hpp"

#include "softflowd_cpp/softflowd_collector.hpp"

namespace {

/// Set by the signal handlers: stop the loop.
volatile std::sig_atomic_t g_stop_requested = 0;

/** getopt_long() value of --log-sequence-gaps, which has no short option. */
constexpr int kOptLogSequenceGaps = 256;

/** Exporter, source port, observation domain and version of a sequence. */
using SequenceKey = std::tuple<std::string, std::uint16_t, std::uint32_t, int>;

/**
 * @brief Report a gap in the sequence numbers (RFC 7011 section 9).
 *
 * IPFIX counts Data Records, NetFlow v5 counts flows and NetFlow v9 counts
 * datagrams. Nothing is expected after an IPFIX message whose records could not
 * all be counted.
 *
 * @param next The number expected next, for each source.
 * @param decoder The decoder, after feed() of this datagram.
 * @param data The datagram.
 * @param exporter The exporter.
 * @param port Its source port: each Transport Session has its own numbers.
 * @original check_sequence().
 */
void
check_sequence (std::map<SequenceKey, std::uint32_t> &next,
                const softflowd_cpp::CollectorDecoder &decoder,
                std::span<const std::uint8_t> data, const std::string &exporter,
                std::uint16_t port) {
  const auto &header = decoder.header();
  if (!header || !header->seq) {
    return;
  }
  const auto be = [&data] (std::size_t pos, std::size_t len) {
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < len; ++i) {
      value = value << 8 | data[pos + i];
    }
    return value;
  };
  std::uint32_t domain = 0, step = 1;
  if (header->version == 10) {
    domain = be (12, 4);
    step = decoder.records();
  } else if (header->version == 9) {
    domain = be (16, 4);
  } else {
    domain = be (20, 2);  // engine type and engine ID
    step = be (2, 2);
  }
  const SequenceKey key{exporter, port, domain, header->version};
  const auto it = next.find (key);
  if (it != next.end() && it->second != *header->seq) {
    std::fprintf (stderr,
                  "%s Sequence gap (v.%d, %s port %u, domain %u): expected %u, got %u\n",
                  softflowd_cpp::text_timestamp().c_str(), header->version,
                  exporter.c_str(), port, domain, it->second, *header->seq);
  }
  if (header->version == 10 && decoder.records_unknown()) {
    next.erase (key);
    return;
  }
  next[key] = *header->seq + step;  // modulo 2^32
}

/**
 * @brief Print the command line usage.
 * @param fp Where to print it.
 * @original usage().
 */
void
usage (std::FILE *fp) {
  std::fputs ("Usage: softflowd_collector+ [-p port] [-b address] [-4 | -6] [-t]\n"
              "Print NetFlow v1, v5, v9 and IPFIX flows received on a UDP port (CSV with\n"
              "the column names of nfdump; with -t the lines of collector.pl).\n"
              "  -p, --port port      UDP port to listen on (default: 4739)\n"
              "  -b, --bind address   address to listen on (default: 127.0.0.1, or ::1 with -6)\n"
              "  -4, --ipv4           listen on IPv4 (the default)\n"
              "  -6, --ipv6           listen on IPv6\n"
              "  -t, --text           print the text lines of collector.pl instead of CSV\n"
              "                       (errors go to standard error)\n"
              "      --log-sequence-gaps  report gaps in the sequence numbers to standard\n"
              "                       error\n"
              "  -h, --help           show this help message and exit\n",
              fp);
}

/**
 * @brief The handler of SIGINT and SIGTERM: leave the loop.
 * @param sig The signal.
 * @original on_signal().
 */
void
on_signal (int sig) {
  (void) sig;
  g_stop_requested = 1;
}

/**
 * @brief Print lines, each with a newline.
 * @param fp Where to print them.
 * @param lines The lines.
 */
void
put_lines (std::FILE *fp, const std::vector<std::string> &lines) {
  for (const std::string &line : lines) {
    std::fputs (line.c_str(), fp);
    std::fputc ('\n', fp);
  }
}

}  // namespace

/**
 * @brief Run the collector.
 * @param argc The number of arguments.
 * @param argv The arguments.
 * @return The exit status.
 * @original main().
 */
int
collector_main (int argc, char **argv) {
  static const struct option longopts[] = {
    {"port", required_argument, nullptr, 'p'},
    {"bind", required_argument, nullptr, 'b'},
    {"ipv4", no_argument, nullptr, '4'},
    {"ipv6", no_argument, nullptr, '6'},
    {"text", no_argument, nullptr, 't'},
    {"help", no_argument, nullptr, 'h'},
    {"log-sequence-gaps", no_argument, nullptr, kOptLogSequenceGaps},
    {nullptr, 0, nullptr, 0}};
  std::string bind_arg, port = "4739";
  bool ipv4 = false, ipv6 = false, text = false, log_gaps = false;
  int c;

  while ((c = getopt_long (argc, argv, "p:b:46th", longopts, nullptr)) != -1) {
    switch (c) {
      case 'p': {
        char *end = nullptr;
        const long portnum = std::strtol (optarg, &end, 10);
        if (*optarg == '\0' || *end != '\0' || portnum < 0 || portnum > 65535) {
          std::fprintf (stderr, "softflowd_collector+: invalid port: '%s'\n", optarg);
          return 2;
        }
        port = std::to_string (portnum);
        break;
      }
      case 'b':
        bind_arg = optarg;
        break;
      case '4':
        ipv4 = true;
        break;
      case '6':
        ipv6 = true;
        break;
      case 't':
        text = true;
        break;
      case kOptLogSequenceGaps:
        log_gaps = true;
        break;
      case 'h':
        usage (stdout);
        return 0;
      default:
        usage (stderr);
        return 2;
    }
  }
  if (optind != argc) {
    usage (stderr);
    return 2;
  }
  if (ipv4 && ipv6) {
    std::fprintf (stderr, "softflowd_collector+: The -4 and -6 are mutually exclusive\n");
    return 2;
  }
  if (bind_arg.empty())
    bind_arg = ipv6 ? "::1" : "127.0.0.1";

  struct addrinfo hints;
  struct addrinfo *res = nullptr;
  std::memset (&hints, 0, sizeof (hints));
  hints.ai_family = bind_arg.find (':') != std::string::npos ? AF_INET6 : AF_INET;
  hints.ai_socktype = SOCK_DGRAM;
  hints.ai_flags = AI_PASSIVE;
  if ((c = getaddrinfo (bind_arg.c_str(), port.c_str(), &hints, &res)) != 0) {
    std::fprintf (stderr, "softflowd_collector+: %s: %s\n", bind_arg.c_str(), gai_strerror (c));
    return 1;
  }
  const int fd = socket (res->ai_family, res->ai_socktype, res->ai_protocol);
  if (fd == -1) {
    std::fprintf (stderr, "softflowd_collector+: socket: %s\n", std::strerror (errno));
    return 1;
  }
  const int rcvbuf = 4 << 20;
  (void) setsockopt (fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof (rcvbuf));
  // Wake up twice a second, to see that a signal has asked to stop.
  const struct timeval tv = {0, 500000};
  (void) setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof (tv));
  if (bind (fd, res->ai_addr, res->ai_addrlen) == -1) {
    std::fprintf (stderr, "softflowd_collector+: bind %s port %s: %s\n", bind_arg.c_str(), port.c_str(), std::strerror (errno));
    return 1;
  }
  freeaddrinfo (res);

  struct sigaction sa;
  std::memset (&sa, 0, sizeof (sa));
  sa.sa_handler = on_signal;  // without SA_RESTART: recvfrom() is interrupted
  sigemptyset (&sa.sa_mask);
  sigaction (SIGINT, &sa, nullptr);
  sigaction (SIGTERM, &sa, nullptr);

  softflowd_cpp::CollectorDecoder decoder;
  static std::array<std::uint8_t, 65535> buf;
  std::map<SequenceKey, std::uint32_t> next_sequence;
  if (!text) {
    std::puts (softflowd_cpp::kCollectorCsvHeader);
    std::fflush (stdout);
  }
  while (!g_stop_requested) {
    struct sockaddr_storage from;
    socklen_t fromlen = sizeof (from);
    char exporter[64];
    const ssize_t n = recvfrom (fd, buf.data(), buf.size(), 0, reinterpret_cast<struct sockaddr *> (&from), &fromlen);

    if (n < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
        continue;
      std::fprintf (stderr, "softflowd_collector+: recvfrom: %s\n", std::strerror (errno));
      return 1;
    }
    if (from.ss_family == AF_INET6)
      inet_ntop (AF_INET6, &reinterpret_cast<struct sockaddr_in6 *> (&from)->sin6_addr, exporter, sizeof (exporter));
    else
      inet_ntop (AF_INET, &reinterpret_cast<struct sockaddr_in *> (&from)->sin_addr, exporter, sizeof (exporter));
    const std::span<const std::uint8_t> data (buf.data(), static_cast<std::size_t> (n));
    const std::uint16_t from_port = ntohs (
      from.ss_family == AF_INET6
        ? reinterpret_cast<struct sockaddr_in6 *> (&from)->sin6_port
        : reinterpret_cast<struct sockaddr_in *> (&from)->sin_port);
    decoder.set_source_port (from_port);
    if (text) {
      const softflowd_cpp::CollectorText lines = softflowd_cpp::datagram_to_text (decoder, data, exporter);
      put_lines (stderr, lines.err);
      put_lines (stdout, lines.out);
    } else {
      const auto flows = decoder.feed (data, exporter);
      // Say why a datagram was discarded (RFC 7011 section 9.1).
      if (!decoder.header()) {
        for (const std::string &note : decoder.notes()) {
          std::fprintf (stderr, "%s %s\n", softflowd_cpp::text_timestamp().c_str(), note.c_str());
        }
      }
      for (const softflowd_cpp::CollectorFlow &flow : flows) {
        std::puts (softflowd_cpp::csv_row (flow).c_str());
      }
    }
    if (log_gaps) {
      check_sequence (next_sequence, decoder, data, exporter, from_port);
    }
    std::fflush (stdout);
  }
  return 0;
}

#ifndef SOFTFLOWD_CPP_NO_MAIN
/**
 * @brief Runs the collector.
 *
 * @param argc Number of arguments.
 * @param argv Arguments.
 * @return The exit status.
 */
int
main (int argc, char **argv) {
  return collector_main (argc, argv);
}
#endif  // SOFTFLOWD_CPP_NO_MAIN
