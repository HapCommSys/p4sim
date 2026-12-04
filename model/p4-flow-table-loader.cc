/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

// The commands follow BMv2 1.15.8: runtime_CLI.py (table, multicast, meter,
// counter and register commands), sswitch_CLI.py and pswitch_CLI.py (mirroring
// and queues), and the Thrift handlers that run their calls
// (src/bm_runtime/Standard_server.cpp, SimplePreLAG_server.cpp, and P4sim's
// p4-core-v1model-thrift.cc and p4-core-psa-thrift.cc). Each Python check comes
// in the CLI's order, with its message. The values cross Thrift as i16, i32 or
// i64 and the handlers convert them to BMv2's types; the loader converts them
// the same way. Where the CLI would end with a Python exception (and skip the
// rest of the file), Parse() hands the file to the CLI.

#include "ns3/p4-flow-table-loader.h"

#include "ns3/log.h"
#include "ns3/p4-core-psa.h"
#include "ns3/p4-core-v1model.h"
#include "ns3/p4-nic-pna.h"
#include "ns3/p4-switch-core.h"

#include <algorithm>
#include <bm/bm_sim/simple_pre.h>
#include <bm/bm_sim/simple_pre_lag.h>
#include <cmath>
#include <cstdlib>
#include <json/json.h>
#include <limits>
#include <set>
#include <sstream>
#include <stdexcept>
#include <unordered_map>

NS_LOG_COMPONENT_DEFINE("P4FlowTableLoader");

namespace ns3
{

namespace
{

/// The outcome of parsing a value or a command
enum class Status
{
    OK,          //!< it runs
    ERROR,       //!< the CLI prints an error and goes on with the next line
    UNSUPPORTED, //!< only the CLI can run it (or it ends the CLI)
};

/// A Python int: its sign and magnitude, least significant byte first, without
/// leading zero bytes
struct PyInteger
{
    bool negative{false};           //!< below zero
    std::vector<uint8_t> magnitude; //!< |value|, empty for 0
};

int
DigitValue(char c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' && c <= 'z')
    {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'Z')
    {
        return c - 'A' + 10;
    }
    return 99;
}

/**
 * Python's int(text, base) for base 0, 2, 8, 10 or 16, on a token without
 * spaces: a sign, for base 0 (and the base itself) the prefix 0x, 0o or 0b,
 * digits with single underscores between them (one may follow the prefix); in
 * base 0, a decimal number with a leading 0 must be all zeros.
 * \return false where Python raises ValueError
 */
bool
ParsePyInt(const std::string& text, int base, PyInteger* value)
{
    size_t i = 0;
    const size_t n = text.size();
    PyInteger v;
    if (i < n && (text[i] == '+' || text[i] == '-'))
    {
        v.negative = (text[i] == '-');
        i++;
    }
    bool prefix = false;
    if (i + 1 < n && text[i] == '0')
    {
        char p = static_cast<char>(std::tolower(static_cast<unsigned char>(text[i + 1])));
        int prefixBase = p == 'x' ? 16 : p == 'o' ? 8 : p == 'b' ? 2 : 0;
        if (prefixBase != 0 && (base == 0 || base == prefixBase))
        {
            base = prefixBase;
            i += 2;
            prefix = true;
        }
    }
    bool zerosOnly = false;
    if (base == 0)
    {
        base = 10;
        zerosOnly = (i < n && text[i] == '0');
    }
    if (prefix && i < n && text[i] == '_')
    {
        i++;
    }
    size_t digits = 0;
    bool underscore = false;
    for (; i < n; i++)
    {
        if (text[i] == '_')
        {
            if (underscore || digits == 0)
            {
                return false;
            }
            underscore = true;
            continue;
        }
        int d = DigitValue(text[i]);
        if (d >= base || (zerosOnly && d != 0))
        {
            return false;
        }
        underscore = false;
        digits++;
        unsigned carry = static_cast<unsigned>(d);
        for (uint8_t& byte : v.magnitude)
        {
            unsigned x = byte * static_cast<unsigned>(base) + carry;
            byte = static_cast<uint8_t>(x & 0xff);
            carry = x >> 8;
        }
        while (carry != 0)
        {
            v.magnitude.push_back(static_cast<uint8_t>(carry & 0xff));
            carry >>= 8;
        }
    }
    if (digits == 0 || underscore)
    {
        return false;
    }
    if (v.magnitude.empty())
    {
        v.negative = false;
    }
    *value = std::move(v);
    return true;
}

/// The value of \p v if it fits a signed integer of \p bits bits (a Thrift i16,
/// i32 or i64); false if Thrift could not send it
bool
FitsThrift(const PyInteger& v, int bits, int64_t* out)
{
    if (v.magnitude.size() > 8)
    {
        return false;
    }
    uint64_t magnitude = 0;
    for (size_t i = v.magnitude.size(); i-- > 0;)
    {
        magnitude = (magnitude << 8) | v.magnitude[i];
    }
    const uint64_t limit = uint64_t{1} << (bits - 1); // |minimum|
    if (v.negative ? magnitude > limit : magnitude >= limit)
    {
        return false;
    }
    *out = v.negative ? static_cast<int64_t>(0 - magnitude) : static_cast<int64_t>(magnitude);
    return true;
}

/// int(text) of Python for an argument that Thrift sends in \p bits bits:
/// ERROR if Python raises, UNSUPPORTED if Thrift cannot send the value
Status
ThriftInt(const std::string& text, int bits, int64_t* out)
{
    PyInteger v;
    if (!ParsePyInt(text, 10, &v))
    {
        return Status::ERROR;
    }
    return FitsThrift(v, bits, out) ? Status::OK : Status::UNSUPPORTED;
}

/**
 * Python's float(text) on a token without spaces: a sign, then inf, infinity
 * or nan in any case, or decimal digits (single underscores between digits)
 * with a point and an exponent. strtod() then rounds as Python does.
 */
bool
ParsePyFloat(const std::string& text, double* value)
{
    size_t i = 0;
    const size_t n = text.size();
    std::string clean;
    double sign = 1;
    if (i < n && (text[i] == '+' || text[i] == '-'))
    {
        sign = (text[i] == '-') ? -1 : 1;
        clean += text[i++];
    }
    std::string word = text.substr(i);
    std::transform(word.begin(), word.end(), word.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    if (word == "inf" || word == "infinity")
    {
        *value = sign * std::numeric_limits<double>::infinity();
        return true;
    }
    if (word == "nan")
    {
        *value = std::numeric_limits<double>::quiet_NaN();
        return true;
    }
    auto isDigit = [&](size_t k) { return k < n && text[k] >= '0' && text[k] <= '9'; };
    auto digitPart = [&]() {
        bool any = false;
        while (i < n)
        {
            if (isDigit(i))
            {
                clean += text[i++];
                any = true;
            }
            else if (text[i] == '_' && any && isDigit(i + 1))
            {
                i++;
            }
            else
            {
                break;
            }
        }
        return any;
    };
    bool integer = digitPart();
    bool fraction = false;
    if (i < n && text[i] == '.')
    {
        clean += text[i++];
        fraction = digitPart();
    }
    if (!integer && !fraction)
    {
        return false;
    }
    if (i < n && (text[i] == 'e' || text[i] == 'E'))
    {
        clean += text[i++];
        if (i < n && (text[i] == '+' || text[i] == '-'))
        {
            clean += text[i++];
        }
        if (!digitPart())
        {
            return false;
        }
    }
    if (i != n)
    {
        return false;
    }
    *value = std::strtod(clean.c_str(), nullptr);
    return true;
}

/// Python's text.split(separator)
std::vector<std::string>
SplitPy(const std::string& text, const std::string& separator)
{
    std::vector<std::string> parts;
    size_t start = 0;
    for (size_t found; (found = text.find(separator, start)) != std::string::npos;)
    {
        parts.push_back(text.substr(start, found - start));
        start = found + separator.size();
    }
    parts.push_back(text.substr(start));
    return parts;
}

/// Python's text.split() for printable ASCII and tabs
std::vector<std::string>
SplitWords(const std::string& text)
{
    std::vector<std::string> words;
    size_t i = 0;
    while (i < text.size())
    {
        while (i < text.size() && (text[i] == ' ' || text[i] == '\t'))
        {
            i++;
        }
        size_t start = i;
        while (i < text.size() && text[i] != ' ' && text[i] != '\t')
        {
            i++;
        }
        if (i > start)
        {
            words.push_back(text.substr(start, i - start));
        }
    }
    return words;
}

/// Python's text.strip() for printable ASCII and tabs
std::string
Strip(const std::string& text)
{
    size_t start = text.find_first_not_of(" \t");
    if (start == std::string::npos)
    {
        return "";
    }
    return text.substr(start, text.find_last_not_of(" \t") - start + 1);
}

/// The CLI's int_to_bytes(): \p bytes big-endian bytes; a negative value gives zeros
Status
IntToBytes(const PyInteger& v, size_t bytes, std::string* out, std::string* message)
{
    if (v.negative || v.magnitude.empty())
    {
        out->assign(bytes, '\0');
        return Status::OK;
    }
    if (v.magnitude.size() > bytes)
    {
        *message = "Parameter is too large";
        return Status::ERROR;
    }
    out->assign(bytes - v.magnitude.size(), '\0');
    for (size_t i = v.magnitude.size(); i-- > 0;)
    {
        out->push_back(static_cast<char>(v.magnitude[i]));
    }
    return Status::OK;
}

/// Bytes of an address whose parts the CLI packs with struct.pack('B'): a part
/// outside 0 to 255 ends the CLI (struct.error)
Status
PackBytes(const std::vector<PyInteger>& parts, std::string* out)
{
    out->clear();
    for (const PyInteger& part : parts)
    {
        if (part.negative || part.magnitude.size() > 1)
        {
            return Status::UNSUPPORTED;
        }
        out->push_back(static_cast<char>(part.magnitude.empty() ? 0 : part.magnitude[0]));
    }
    return Status::OK;
}

/// The CLI's ipv4Addr_to_bytes(), for a value with a '.'
Status
ParseIpv4(const std::string& text, std::string* out, std::string* message)
{
    std::vector<std::string> parts = SplitPy(text, ".");
    std::vector<PyInteger> values(parts.size());
    bool valid = parts.size() == 4;
    for (size_t i = 0; valid && i < parts.size(); i++)
    {
        valid = ParsePyInt(parts[i], 10, &values[i]);
    }
    if (!valid)
    {
        *message = "Invalid IPv4 address";
        return Status::ERROR;
    }
    return PackBytes(values, out);
}

/// The CLI's macAddr_to_bytes(), for a value with a ':'
Status
ParseMac(const std::string& text, std::string* out, std::string* message)
{
    std::vector<std::string> parts = SplitPy(text, ":");
    std::vector<PyInteger> values(parts.size());
    bool valid = parts.size() == 6;
    for (size_t i = 0; valid && i < parts.size(); i++)
    {
        valid = ParsePyInt(parts[i], 16, &values[i]);
    }
    if (!valid)
    {
        *message = "Invalid MAC address";
        return Status::ERROR;
    }
    return PackBytes(values, out);
}

/**
 * The CLI's ipv6Addr_to_bytes(), for a value with a ':': Python's
 * ipaddress.IPv6Address (_ip_int_from_string). A scope ID (%) and an IPv4
 * suffix are left to the CLI.
 */
Status
ParseIpv6(const std::string& text, std::string* out, std::string* message)
{
    *message = "Invalid IPv6 address";
    if (text.find('%') != std::string::npos)
    {
        return Status::UNSUPPORTED;
    }
    std::vector<std::string> parts = SplitPy(text, ":");
    if (parts.size() < 3)
    {
        return Status::ERROR;
    }
    if (parts.back().find('.') != std::string::npos)
    {
        return Status::UNSUPPORTED;
    }
    const size_t hextets = 8;
    if (parts.size() > hextets + 1)
    {
        return Status::ERROR;
    }
    size_t skip = 0; // index of the empty part of '::', 0 = none
    for (size_t i = 1; i + 1 < parts.size(); i++)
    {
        if (parts[i].empty())
        {
            if (skip != 0)
            {
                return Status::ERROR;
            }
            skip = i;
        }
    }
    size_t high = 0;
    size_t low = 0;
    size_t skipped = 0;
    if (skip != 0)
    {
        high = skip;
        low = parts.size() - skip - 1;
        if (parts.front().empty() && --high != 0)
        {
            return Status::ERROR;
        }
        if (parts.back().empty() && --low != 0)
        {
            return Status::ERROR;
        }
        if (high + low >= hextets)
        {
            return Status::ERROR;
        }
        skipped = hextets - (high + low);
    }
    else
    {
        if (parts.size() != hextets || parts.front().empty() || parts.back().empty())
        {
            return Status::ERROR;
        }
        high = parts.size();
    }
    std::vector<uint16_t> words;
    auto hextet = [&](const std::string& part) {
        if (part.empty() || part.size() > 4 ||
            part.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
        {
            return false;
        }
        words.push_back(static_cast<uint16_t>(std::strtoul(part.c_str(), nullptr, 16)));
        return true;
    };
    for (size_t i = 0; i < high; i++)
    {
        if (!hextet(parts[i]))
        {
            return Status::ERROR;
        }
    }
    words.insert(words.end(), skipped, 0);
    for (size_t i = parts.size() - low; i < parts.size(); i++)
    {
        if (!hextet(parts[i]))
        {
            return Status::ERROR;
        }
    }
    out->clear();
    for (uint16_t word : words)
    {
        out->push_back(static_cast<char>(word >> 8));
        out->push_back(static_cast<char>(word & 0xff));
    }
    return Status::OK;
}

/**
 * The CLI's parse_param(): a value for a field of \p width bits
 * \param message the UIn_BadParamError text if ERROR
 */
Status
ParseParam(const std::string& text, int width, std::string* out, std::string* message)
{
    if (width == 32 && text.find('.') != std::string::npos)
    {
        return ParseIpv4(text, out, message);
    }
    if (width == 48 && text.find(':') != std::string::npos)
    {
        return ParseMac(text, out, message);
    }
    if (width == 128 && text.find(':') != std::string::npos)
    {
        return ParseIpv6(text, out, message);
    }
    PyInteger v;
    if (!ParsePyInt(text, 0, &v))
    {
        *message = "Invalid input, could not cast to integer, try in hex with 0x prefix";
        return Status::ERROR;
    }
    return IntToBytes(v, static_cast<size_t>((width + 7) / 8), out, message);
}

/// The Thrift names of BMv2's error codes, as the CLI prints them
std::string
CodeName(const std::vector<const char*>& names, int code)
{
    if (code > 0 && static_cast<size_t>(code) < names.size())
    {
        return names[code];
    }
    return std::to_string(code);
}

std::string
TableError(bm::MatchErrorCode code)
{
    static const std::vector<const char*> names = {
        "SUCCESS",
        "TABLE_FULL",
        "INVALID_HANDLE",
        "EXPIRED_HANDLE",
        "COUNTERS_DISABLED",
        "METERS_DISABLED",
        "AGEING_DISABLED",
        "INVALID_TABLE_NAME",
        "INVALID_ACTION_NAME",
        "WRONG_TABLE_TYPE",
        "INVALID_MBR_HANDLE",
        "MBR_STILL_USED",
        "MBR_ALREADY_IN_GRP",
        "MBR_NOT_IN_GRP",
        "INVALID_GRP_HANDLE",
        "GRP_STILL_USED",
        "EMPTY_GRP",
        "DUPLICATE_ENTRY",
        "BAD_MATCH_KEY",
        "INVALID_METER_OPERATION",
        "DEFAULT_ACTION_IS_CONST",
        "DEFAULT_ENTRY_IS_CONST",
        "NO_DEFAULT_ENTRY",
        "INVALID_ACTION_PROFILE_NAME",
        "NO_ACTION_PROFILE_SELECTION",
        "IMMUTABLE_TABLE_ENTRIES",
        "BAD_ACTION_DATA",
        "NO_TABLE_KEY",
        "ERROR",
    };
    return "Invalid table operation (" + CodeName(names, static_cast<int>(code)) + ")";
}

std::string
MeterError(int code)
{
    static const std::vector<const char*> names = {"SUCCESS",
                                                   "INVALID_METER_NAME",
                                                   "INVALID_INDEX",
                                                   "BAD_RATES_LIST",
                                                   "INVALID_INFO_RATE_VALUE",
                                                   "INVALID_BURST_SIZE_VALUE",
                                                   "ERROR"};
    return "Invalid meter operation (" + CodeName(names, code) + ")";
}

std::string
CounterError(int code)
{
    static const std::vector<const char*> names = {"SUCCESS",
                                                   "INVALID_COUNTER_NAME",
                                                   "INVALID_INDEX",
                                                   "ERROR"};
    return "Invalid counter operation (" + CodeName(names, code) + ")";
}

std::string
RegisterError(int code)
{
    static const std::vector<const char*> names = {"SUCCESS",
                                                   "INVALID_REGISTER_NAME",
                                                   "INVALID_INDEX",
                                                   "ERROR"};
    return "Invalid register operation (" + CodeName(names, code) + ")";
}

std::string
PreError(int code)
{
    static const std::vector<const char*> names = {"SUCCESS",
                                                   "TABLE_FULL",
                                                   "INVALID_MGID",
                                                   "INVALID_MGRP_HANDLE",
                                                   "INVALID_L1_HANDLE",
                                                   "ERROR"};
    return "Invalid PRE operation (" + CodeName(names, code) + ")";
}

/// Python's "%d" % len(...) and str(int)
std::string
Str(size_t n)
{
    return std::to_string(n);
}

} // namespace

// ---------------------------------------------------------------------------
// The P4 program, as the CLI's load_json_str() reads it
// ---------------------------------------------------------------------------

struct P4FlowTableLoader::Program
{
    /// MatchType of runtime_CLI.py
    enum class MatchType
    {
        EXACT,
        LPM,
        TERNARY,
        VALID,
        RANGE,
    };

    /// An action and the widths of its parameters
    struct Action
    {
        std::string name;        //!< full name
        std::vector<int> widths; //!< bits of each parameter
    };

    /// A key field
    struct KeyField
    {
        MatchType type; //!< match kind
        int width;      //!< bits
    };

    /// A match table
    struct Table
    {
        std::string name;                 //!< full name
        MatchType type{MatchType::EXACT}; //!< match type of the table
        bool timeout{false};              //!< support_timeout
        std::vector<KeyField> key;        //!< key fields
        std::set<std::string> actions;    //!< full names of its actions
    };

    /// A meter array (meter_arrays; PSA: also the Meter externs)
    struct Meter
    {
        std::string name;    //!< full name
        bool direct{false};  //!< is_direct
        bool binding{false}; //!< has a table (direct)
        std::string table;   //!< the table of a direct meter
        int rateCount{-1};   //!< rate_count; -1 = none
    };

    /// A counter array
    struct Counter
    {
        std::string name;   //!< full name
        bool direct{false}; //!< is_direct
        std::string table;  //!< the table of a direct counter
    };

    bool usable{true}; //!< the CLI can read the program
    std::map<std::string, Action> actions;
    std::map<std::string, Table> tables;
    std::map<std::string, Meter> meters;
    std::map<std::string, Counter> counters;
    std::set<std::string> registers;

    /// A unique suffix (or the full name) -> the full name, for one kind of resource
    using Suffixes = std::unordered_map<std::string, std::string>;
    Suffixes tableSuffixes;
    Suffixes actionSuffixes;
    Suffixes meterSuffixes;
    Suffixes counterSuffixes;
    Suffixes registerSuffixes;

    /// Fill \p suffixes from the full names: the CLI accepts every suffix of
    /// dot-separated parts that only one resource of the kind has
    static void BuildSuffixes(const std::vector<std::string>& names, Suffixes* suffixes)
    {
        std::unordered_map<std::string, int> count;
        for (const std::string& name : names)
        {
            size_t start = name.size();
            while (true)
            {
                size_t dot = (start == 0) ? std::string::npos : name.rfind('.', start - 1);
                start = (dot == std::string::npos) ? 0 : dot + 1;
                std::string suffix = name.substr(start);
                (*suffixes)[suffix] = name;
                count[suffix]++;
                if (start == 0)
                {
                    break;
                }
                start = dot;
            }
        }
        for (const auto& [suffix, n] : count)
        {
            if (n > 1)
            {
                suffixes->erase(suffix);
            }
        }
    }

    /// The full name for a name given in a command, or empty
    static std::string Lookup(const Suffixes& suffixes, const std::string& name)
    {
        auto it = suffixes.find(name);
        return it == suffixes.end() ? "" : it->second;
    }

    static bool MatchTypeFrom(const Json::Value& value, MatchType* type)
    {
        static const std::map<std::string, MatchType> types = {{"exact", MatchType::EXACT},
                                                               {"lpm", MatchType::LPM},
                                                               {"ternary", MatchType::TERNARY},
                                                               {"valid", MatchType::VALID},
                                                               {"range", MatchType::RANGE}};
        auto it = value.isString() ? types.find(value.asString()) : types.end();
        if (it == types.end())
        {
            return false;
        }
        *type = it->second;
        return true;
    }

    /// Read \p json; usable stays true only if load_json_str() would succeed
    void Read(const std::string& json, Cli cli);
};

void
P4FlowTableLoader::Program::Read(const std::string& json, Cli cli)
{
    Json::Value root;
    Json::CharReaderBuilder builder;
    std::string errors;
    std::istringstream in(json);
    usable = Json::parseFromStream(builder, in, &root, &errors) && root.isObject();
    if (!usable)
    {
        return;
    }
    auto list = [&](const Json::Value& object, const char* key) -> const Json::Value& {
        static const Json::Value empty(Json::arrayValue);
        if (!object.isMember(key))
        {
            return empty;
        }
        if (!object[key].isArray())
        {
            usable = false;
            return empty;
        }
        return object[key];
    };
    auto has = [&](const Json::Value& object, std::initializer_list<const char*> keys) {
        for (const char* key : keys)
        {
            if (!object.isObject() || !object.isMember(key))
            {
                usable = false;
                return false;
            }
        }
        return true;
    };

    for (const Json::Value& a : list(root, "actions"))
    {
        if (!has(a, {"name", "id", "runtime_data"}) || !a["runtime_data"].isArray())
        {
            usable = false;
            return;
        }
        Action action{a["name"].asString(), {}};
        for (const Json::Value& p : a["runtime_data"])
        {
            if (!has(p, {"name", "bitwidth"}) || !p["bitwidth"].isInt())
            {
                usable = false;
                return;
            }
            action.widths.push_back(p["bitwidth"].asInt());
        }
        actions[action.name] = action;
    }

    // The width of a header field, as get_header_type() and get_field_bitwidth()
    auto fieldWidth = [&](const std::string& header, const std::string& field, int* width) {
        for (const Json::Value& h : list(root, "headers"))
        {
            if (h["name"].asString() != header)
            {
                continue;
            }
            for (const Json::Value& t : list(root, "header_types"))
            {
                if (t["name"].asString() != h["header_type"].asString())
                {
                    continue;
                }
                for (const Json::Value& f : t["fields"])
                {
                    if (f.isArray() && f.size() >= 2 && f[0].asString() == field)
                    {
                        if (!f[1].isInt())
                        {
                            return false;
                        }
                        *width = f[1].asInt();
                        return true;
                    }
                }
                return false;
            }
            return false;
        }
        return false;
    };

    for (const Json::Value& pipeline : list(root, "pipelines"))
    {
        if (!has(pipeline, {"tables"}))
        {
            return;
        }
        for (const Json::Value& t : list(pipeline, "tables"))
        {
            if (!has(t, {"name", "id", "match_type", "type", "support_timeout", "actions", "key"}))
            {
                return;
            }
            Table table;
            table.name = t["name"].asString();
            std::string type = t["type"].asString();
            if (!MatchTypeFrom(t["match_type"], &table.type) ||
                (type != "simple" && type != "indirect" && type != "indirect_ws"))
            {
                usable = false;
                return;
            }
            table.timeout = t["support_timeout"].asBool();
            for (const Json::Value& name : t["actions"])
            {
                if (actions.count(name.asString()) == 0)
                {
                    usable = false;
                    return;
                }
                table.actions.insert(name.asString());
            }
            if (type != "simple" && !t.isMember("action_profile") && !t.isMember("act_prof_name"))
            {
                usable = false;
                return;
            }
            for (const Json::Value& k : t["key"])
            {
                KeyField field{MatchType::EXACT, 1};
                if (!has(k, {"target", "match_type"}) ||
                    !MatchTypeFrom(k["match_type"], &field.type))
                {
                    usable = false;
                    return;
                }
                const Json::Value& target = k["target"];
                if (field.type == MatchType::VALID)
                {
                    usable = usable && target.isString();
                }
                else if (!target.isArray() || target.size() < 2)
                {
                    usable = false;
                }
                else if (target[1].asString() != "$valid$" &&
                         !fieldWidth(target[0].asString(), target[1].asString(), &field.width))
                {
                    usable = false;
                }
                if (!usable)
                {
                    return;
                }
                table.key.push_back(field);
            }
            tables[table.name] = table;
        }
    }

    for (const Json::Value& m : list(root, "meter_arrays"))
    {
        if (!has(m, {"name", "id", "type", "rate_count"}))
        {
            return;
        }
        Meter meter;
        meter.name = m["name"].asString();
        meter.direct = m.isMember("is_direct") && m["is_direct"].asBool();
        if (meter.direct)
        {
            if (!has(m, {"binding"}))
            {
                return;
            }
            meter.binding = true;
            meter.table = m["binding"].asString();
        }
        else if (!has(m, {"size"}))
        {
            return;
        }
        std::string type = m["type"].asString();
        if ((type != "packets" && type != "bytes") || !m["rate_count"].isInt())
        {
            usable = false;
            return;
        }
        meter.rateCount = m["rate_count"].asInt();
        meters[meter.name] = meter;
    }
    for (const Json::Value& c : list(root, "counter_arrays"))
    {
        if (!has(c, {"name", "id", "is_direct"}))
        {
            return;
        }
        Counter counter;
        counter.name = c["name"].asString();
        counter.direct = c["is_direct"].asBool();
        if (!has(c, {counter.direct ? "binding" : "size"}))
        {
            return;
        }
        counter.table = counter.direct ? c["binding"].asString() : "";
        counters[counter.name] = counter;
    }
    for (const Json::Value& r : list(root, "register_arrays"))
    {
        if (!has(r, {"name", "id", "size", "bitwidth"}))
        {
            return;
        }
        registers.insert(r["name"].asString());
    }
    for (const Json::Value& c : list(root, "calculations"))
    {
        if (!has(c, {"name", "algo"}))
        {
            return;
        }
    }
    for (const Json::Value& v : list(root, "parse_vsets"))
    {
        if (!has(v, {"name", "id", "compressed_bitwidth"}))
        {
            return;
        }
    }
    if (cli == Cli::PSA_SWITCH)
    {
        // load_json_psa(): the Meter externs are meter arrays too
        for (const Json::Value& e : list(root, "extern_instances"))
        {
            if (!has(e, {"type"}) || e["type"].asString() != "Meter")
            {
                if (!usable)
                {
                    return;
                }
                continue;
            }
            if (!has(e, {"name", "id"}))
            {
                return;
            }
            Meter meter;
            meter.name = e["name"].asString();
            for (const Json::Value& attribute : e["attribute_values"])
            {
                const Json::Value& value = attribute["value"];
                std::string name = attribute["name"].asString();
                if (name == "is_direct")
                {
                    // value == True in Python: true or 1
                    meter.direct = (value.isBool() && value.asBool()) ||
                                   (value.isIntegral() && !value.isBool() && value.asInt64() == 1);
                }
                else if (name == "rate_count")
                {
                    meter.rateCount = value.isInt() ? value.asInt() : -1;
                }
            }
            meters[meter.name] = meter;
        }
    }

    std::vector<std::string> names;
    auto build = [&](const auto& map, Suffixes* suffixes) {
        names.clear();
        for (const auto& entry : map)
        {
            names.push_back(entry.first);
        }
        BuildSuffixes(names, suffixes);
    };
    build(tables, &tableSuffixes);
    build(actions, &actionSuffixes);
    build(meters, &meterSuffixes);
    build(counters, &counterSuffixes);
    names.assign(registers.begin(), registers.end());
    BuildSuffixes(names, &registerSuffixes);
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

struct P4FlowTableLoader::Command
{
    /// What the command does
    enum class Op
    {
        ERROR, //!< nothing: the CLI prints an error
        TABLE_ADD,
        TABLE_SET_DEFAULT,
        TABLE_SET_TIMEOUT,
        MC_MGRP_CREATE,
        MC_NODE_CREATE,
        MC_NODE_ASSOCIATE,
        MC_SET_LAG_MEMBERSHIP,
        MIRRORING_ADD,
        MIRRORING_ADD_MC,
        MIRRORING_DELETE,
        QUEUE_DEPTH,
        QUEUE_RATE,
        METER_ARRAY_SET_RATES,
        METER_SET_RATES,
        TABLE_METER_SET_RATES,
        REGISTER_WRITE,
        COUNTER_WRITE,
        TABLE_COUNTER_WRITE,
    };

    Line line;                                   //!< its line
    Op op{Op::ERROR};                            //!< what it does
    std::string error;                           //!< ERROR: the CLI's message
    std::string name;                            //!< the table, meter, counter or register
    std::string action;                          //!< the action
    std::vector<bm::MatchKeyParam> key;          //!< the match key
    std::vector<std::string> data;               //!< the action data, a byte string per parameter
    std::vector<int64_t> numbers;                //!< the numbers that the Thrift call carries
    std::string ports;                           //!< mc_*: the port map, as the CLI sends it
    std::string lags;                            //!< mc_node_create: the LAG map
    std::vector<bm::Meter::rate_config_t> rates; //!< meter rates
};

namespace
{

using Program = P4FlowTableLoader::Program;
using Command = P4FlowTableLoader::Command;
using Op = P4FlowTableLoader::Command::Op;

/// Parses one command line, as the CLI's RuntimeAPI (cmd.Cmd) does
class LineParser
{
  public:
    LineParser(const Program& program, const P4FlowTableLoader::Target& target, Command* command)
        : m_program(program),
          m_target(target),
          m_command(command)
    {
    }

    /// Parse \p text; UNSUPPORTED sets \p why
    Status Parse(const std::string& text, std::string* name, std::string* why);

  private:
    /// An error that the CLI prints, continuing with the next line
    Status Fail(const std::string& error)
    {
        m_command->op = Op::ERROR;
        m_command->error = error;
        return Status::ERROR;
    }

    /// UIn_Error
    Status Error(const std::string& info)
    {
        return Fail("Error: " + info);
    }

    /// Only the CLI can run this line
    Status Unsupported(const std::string& why)
    {
        m_why = why;
        return Status::UNSUPPORTED;
    }

    /// at_least_n_args()
    bool AtLeast(size_t n)
    {
        if (m_args.size() < n)
        {
            Error("Insufficient number of args");
            return false;
        }
        return true;
    }

    /// exactly_n_args()
    bool Exactly(size_t n)
    {
        if (m_args.size() != n)
        {
            Error("Wrong number of args, expected " + Str(n) + " but got " + Str(m_args.size()));
            return false;
        }
        return true;
    }

    /// An integer that the CLI reads with int() and sends in \p bits bits; on
    /// ERROR it prints UIn_Error(\p message)
    Status Int(const std::string& text, int bits, const std::string& message)
    {
        int64_t value = 0;
        Status s = ThriftInt(text, bits, &value);
        if (s == Status::ERROR)
        {
            return Error(message);
        }
        if (s == Status::UNSUPPORTED)
        {
            return Unsupported("the number " + text + " does not fit the CLI's Thrift call");
        }
        m_command->numbers.push_back(value);
        return Status::OK;
    }

    /// parse_int() of sswitch_CLI.py and pswitch_CLI.py
    Status ParseInt(const std::string& text, const std::string& what, int bits)
    {
        return Int(text, bits, "Bad format for " + what + ", expected integer");
    }

    /// The table of a command (get_res()), or nullptr after an error
    const Program::Table* GetTable(const std::string& name)
    {
        std::string full = Program::Lookup(m_program.tableSuffixes, name);
        if (full.empty())
        {
            Error("Invalid table name (" + name + ")");
            return nullptr;
        }
        return &m_program.tables.at(full);
    }

    /// Table.get_action(): an action of \p table, or nullptr
    const Program::Action* GetAction(const Program::Table& table, const std::string& name) const
    {
        std::string full = Program::Lookup(m_program.actionSuffixes, name);
        if (full.empty() || table.actions.count(full) == 0)
        {
            return nullptr;
        }
        return &m_program.actions.at(full);
    }

    Status ParseRuntimeData(const Program::Action& action, size_t first, size_t count);
    Status ParseMatchKey(const Program::Table& table, size_t first);
    Status ParseKeyValue(const std::string& text, int width, std::string* out);
    Status ParseRates(size_t first);
    Status ParsePortMap(size_t first, size_t end, const std::string& description, std::string* map);

    Status TableAdd();
    Status TableSetDefault();
    Status TableSetTimeout();
    Status McMgrpCreate();
    Status McNodeCreate();
    Status McNodeAssociate();
    Status McSetLagMembership();
    Status MirroringAdd(bool multicast);
    Status MirroringDelete();
    Status SetQueue(bool rate);
    Status MeterArraySetRates();
    Status MeterSetRates();
    Status RegisterWrite();
    Status CounterWrite();

    const Program& m_program;                  //!< the P4 program
    const P4FlowTableLoader::Target& m_target; //!< the switch
    Command* m_command;                        //!< the command being parsed
    std::vector<std::string> m_args;           //!< its arguments (line.split())
    std::string m_why;                         //!< why only the CLI can run it
};

Status
LineParser::Parse(const std::string& text, std::string* name, std::string* why)
{
    for (char c : text)
    {
        if ((c < 0x20 && c != '\t') || c > 0x7e)
        {
            *name = "the line";
            *why = "it holds characters other than printable ASCII";
            return Status::UNSUPPORTED;
        }
    }
    // cmd.Cmd.parseline(): the command is the leading identifier characters
    std::string line = Strip(text);
    size_t i = 0;
    while (i < line.size() && (std::isalnum(static_cast<unsigned char>(line[i])) || line[i] == '_'))
    {
        i++;
    }
    std::string cmd = line.substr(0, i);
    m_args = SplitWords(Strip(line.substr(i)));
    *name = cmd.empty() ? line : cmd;
    for (const std::string& arg : m_args)
    {
        // Python's int() refuses decimal numbers of more than 4300 digits
        if (arg.size() > 4000)
        {
            *why = "it has an argument of more than 4000 characters";
            return Status::UNSUPPORTED;
        }
    }

    static const std::map<std::string, Status (LineParser::*)()> commands = {
        {"table_add", &LineParser::TableAdd},
        {"table_set_default", &LineParser::TableSetDefault},
        {"table_set_timeout", &LineParser::TableSetTimeout},
        {"mc_mgrp_create", &LineParser::McMgrpCreate},
        {"mc_node_create", &LineParser::McNodeCreate},
        {"mc_node_associate", &LineParser::McNodeAssociate},
        {"mc_set_lag_membership", &LineParser::McSetLagMembership},
        {"mirroring_delete", &LineParser::MirroringDelete},
        {"meter_array_set_rates", &LineParser::MeterArraySetRates},
        {"meter_set_rates", &LineParser::MeterSetRates},
        {"register_write", &LineParser::RegisterWrite},
        {"counter_write", &LineParser::CounterWrite},
    };
    Status status = Status::UNSUPPORTED;
    m_why = "it is not supported in the process";
    auto it = commands.find(cmd);
    if (it != commands.end())
    {
        status = (this->*(it->second))();
    }
    else if (cmd == "mirroring_add" || cmd == "mirroring_add_mc")
    {
        status = MirroringAdd(cmd == "mirroring_add_mc");
    }
    else if (cmd == "set_queue_depth" || cmd == "set_queue_rate")
    {
        status = SetQueue(cmd == "set_queue_rate");
    }
    if (status == Status::UNSUPPORTED)
    {
        *why = m_why;
    }
    return status;
}

Status
LineParser::ParseKeyValue(const std::string& text, int width, std::string* out)
{
    std::string message;
    Status s = ParseParam(text, width, out, &message);
    if (s == Status::ERROR)
    {
        return Fail("Invalid match key: Error while parsing " + text + " - " + message);
    }
    if (s == Status::UNSUPPORTED)
    {
        return Unsupported("the value " + text + " ends the CLI");
    }
    return Status::OK;
}

/// parse_runtime_data(): the action data in m_args[first, first + count)
Status
LineParser::ParseRuntimeData(const Program::Action& action, size_t first, size_t count)
{
    for (size_t i = 0; i < count; i++)
    {
        const std::string& text = m_args[first + i];
        std::string bytes;
        std::string message;
        Status s = ParseParam(text, action.widths[i], &bytes, &message);
        if (s == Status::ERROR)
        {
            return Fail("Invalid runtime data: Error while parsing " + text + " - " + message);
        }
        if (s == Status::UNSUPPORTED)
        {
            return Unsupported("the value " + text + " ends the CLI");
        }
        m_command->data.push_back(std::move(bytes));
    }
    return Status::OK;
}

/// parse_match_key(): the key fields from m_args[first]
Status
LineParser::ParseMatchKey(const Program::Table& table, size_t first)
{
    using Type = bm::MatchKeyParam::Type;
    for (size_t i = 0; i < table.key.size(); i++)
    {
        const std::string& field = m_args[first + i];
        const int width = table.key[i].width;
        std::string key;
        std::string mask;
        Status s = Status::OK;
        switch (table.key[i].type)
        {
        case Program::MatchType::EXACT:
            if ((s = ParseKeyValue(field, width, &key)) == Status::OK)
            {
                m_command->key.emplace_back(Type::EXACT, key);
            }
            break;
        case Program::MatchType::LPM: {
            std::vector<std::string> parts = SplitPy(field, "/");
            if (parts.size() != 2)
            {
                return Fail("Invalid match key: Invalid LPM value " + field +
                            ", use '/' to separate prefix and length");
            }
            if ((s = ParseKeyValue(parts[0], width, &key)) != Status::OK)
            {
                return s;
            }
            int64_t length = 0;
            if (ThriftInt(parts[1], 32, &length) != Status::OK)
            {
                return Unsupported("the prefix length of " + field + " ends the CLI");
            }
            m_command->key.emplace_back(Type::LPM, key, static_cast<int>(length));
            break;
        }
        case Program::MatchType::TERNARY: {
            std::vector<std::string> parts = SplitPy(field, "&&&");
            if (parts.size() != 2)
            {
                return Fail("Invalid match key: Invalid ternary value " + field +
                            ", use '&&&' to separate key and mask");
            }
            if ((s = ParseKeyValue(parts[0], width, &key)) == Status::OK &&
                (s = ParseKeyValue(parts[1], width, &mask)) == Status::OK)
            {
                m_command->key.emplace_back(Type::TERNARY, key, mask);
            }
            break;
        }
        case Program::MatchType::VALID: {
            PyInteger v;
            if (!ParsePyInt(field, 10, &v))
            {
                return Unsupported("the valid key " + field + " ends the CLI");
            }
            m_command->key.emplace_back(Type::VALID,
                                        std::string(1, v.magnitude.empty() ? '\0' : '\1'));
            break;
        }
        case Program::MatchType::RANGE: {
            std::vector<std::string> parts = SplitPy(field, "->");
            if (parts.size() != 2)
            {
                return Fail("Invalid match key: Invalid range value " + field +
                            ", use '->' to separate range start and range end");
            }
            if ((s = ParseKeyValue(parts[0], width, &key)) != Status::OK ||
                (s = ParseKeyValue(parts[1], width, &mask)) != Status::OK)
            {
                return s;
            }
            if (key > mask)
            {
                return Fail("Invalid match key: start is less than end in expression " + field);
            }
            m_command->key.emplace_back(Type::RANGE, key, mask);
            break;
        }
        }
        if (s != Status::OK)
        {
            return s;
        }
    }
    return Status::OK;
}

Status
LineParser::TableAdd()
{
    if (!AtLeast(3))
    {
        return Status::ERROR;
    }
    const Program::Table* table = GetTable(m_args[0]);
    if (!table)
    {
        return Status::ERROR;
    }
    const Program::Action* action = GetAction(*table, m_args[1]);
    if (!action)
    {
        return Error("Table " + m_args[0] + " has no action " + m_args[1]);
    }
    int64_t priority = 0;
    if (table->type == Program::MatchType::TERNARY || table->type == Program::MatchType::RANGE)
    {
        std::string last = m_args.back();
        m_args.pop_back();
        Status s = ThriftInt(last, 32, &priority);
        if (s == Status::ERROR)
        {
            return Error("Table is ternary, but could not extract a valid priority from args");
        }
        if (s == Status::UNSUPPORTED)
        {
            return Unsupported("the priority " + last + " does not fit the CLI's Thrift call");
        }
        if (m_args.size() == 2)
        {
            return Unsupported("it has no match key (the CLI ends)");
        }
    }
    // The match key ends at "=>"; without one, at the last argument
    size_t arrow = 2;
    while (arrow + 1 < m_args.size() && m_args[arrow] != "=>")
    {
        arrow++;
    }
    const size_t keyFields = arrow - 2;
    const size_t params = (m_args[arrow] == "=>") ? m_args.size() - arrow - 1 : 0;
    if (keyFields != table->key.size())
    {
        return Error("Table " + m_args[0] + " needs " + Str(table->key.size()) + " key fields");
    }
    if (params != action->widths.size())
    {
        return Error("Action " + action->name + " needs " + Str(action->widths.size()) +
                     " parameters");
    }
    Status s = ParseRuntimeData(*action, arrow + 1, params);
    if (s != Status::OK)
    {
        return s;
    }
    if ((s = ParseMatchKey(*table, 2)) != Status::OK)
    {
        return s;
    }
    m_command->op = Op::TABLE_ADD;
    m_command->name = table->name;
    m_command->action = action->name;
    m_command->numbers = {priority};
    return Status::OK;
}

Status
LineParser::TableSetDefault()
{
    if (!AtLeast(2))
    {
        return Status::ERROR;
    }
    const Program::Table* table = GetTable(m_args[0]);
    if (!table)
    {
        return Status::ERROR;
    }
    const Program::Action* action = GetAction(*table, m_args[1]);
    if (!action)
    {
        return Error("Table " + m_args[0] + " has no action " + m_args[1]);
    }
    if (m_args.size() - 2 != action->widths.size())
    {
        return Error("Action " + m_args[1] + " needs " + Str(action->widths.size()) +
                     " parameters");
    }
    Status s = ParseRuntimeData(*action, 2, m_args.size() - 2);
    if (s != Status::OK)
    {
        return s;
    }
    m_command->op = Op::TABLE_SET_DEFAULT;
    m_command->name = table->name;
    m_command->action = action->name;
    return Status::OK;
}

Status
LineParser::TableSetTimeout()
{
    if (!Exactly(3))
    {
        return Status::ERROR;
    }
    const Program::Table* table = GetTable(m_args[0]);
    if (!table)
    {
        return Status::ERROR;
    }
    if (!table->timeout)
    {
        return Error("Table " + m_args[0] + " does not support entry timeouts");
    }
    Status s = Int(m_args[1], 32, "Bad format for entry handle");
    if (s == Status::OK)
    {
        s = Int(m_args[2], 32, "Bad format for timeout");
    }
    if (s != Status::OK)
    {
        return s;
    }
    m_command->op = Op::TABLE_SET_TIMEOUT;
    m_command->name = table->name;
    return Status::OK;
}

/// ports_to_port_map_str() of m_args[first, end)
Status
LineParser::ParsePortMap(size_t first, size_t end, const std::string& description, std::string* map)
{
    std::vector<int64_t> ports;
    for (size_t i = first; i < end; i++)
    {
        PyInteger v;
        if (!ParsePyInt(m_args[i], 10, &v) || v.negative)
        {
            return Error("'" + m_args[i] + "' is not a valid " + description + " number");
        }
        int64_t port = 0;
        if (!FitsThrift(v, 32, &port))
        {
            return Unsupported("the " + description + " number " + m_args[i] + " is too large");
        }
        ports.push_back(port);
    }
    std::sort(ports.begin(), ports.end());
    int64_t last = 0;
    map->clear();
    for (int64_t port : ports)
    {
        if (port == last - 1)
        {
            return Error("Found duplicate " + description + " number '" + std::to_string(port) +
                         "'");
        }
        if (port >= 65536)
        {
            return Unsupported("the " + description + " number " + std::to_string(port) +
                               " is too large");
        }
        map->append(static_cast<size_t>(port - last), '0');
        map->push_back('1');
        last = port + 1;
    }
    std::reverse(map->begin(), map->end());
    return Status::OK;
}

Status
LineParser::McMgrpCreate()
{
    if (!m_target.pre)
    {
        return Unsupported("this switch has no packet replication engine for the CLI");
    }
    if (!Exactly(1))
    {
        return Status::ERROR;
    }
    Status s = Int(m_args[0], 32, "Bad format for multicast group id");
    if (s == Status::OK)
    {
        m_command->op = Op::MC_MGRP_CREATE;
    }
    return s;
}

Status
LineParser::McNodeCreate()
{
    if (!m_target.pre)
    {
        return Unsupported("this switch has no packet replication engine for the CLI");
    }
    if (!AtLeast(1))
    {
        return Status::ERROR;
    }
    PyInteger rid;
    if (!ParsePyInt(m_args[0], 10, &rid))
    {
        return Error("Bad format for rid");
    }
    size_t bar = 1;
    while (bar < m_args.size() && m_args[bar] != "|")
    {
        bar++;
    }
    Status s = ParsePortMap(1, bar, "port", &m_command->ports);
    if (s == Status::OK)
    {
        s = ParsePortMap(std::min(bar + 1, m_args.size()), m_args.size(), "lag", &m_command->lags);
    }
    if (s != Status::OK)
    {
        return s;
    }
    int64_t value = 0;
    if (!FitsThrift(rid, 32, &value))
    {
        return Unsupported("the rid " + m_args[0] + " does not fit the CLI's Thrift call");
    }
    m_command->op = Op::MC_NODE_CREATE;
    m_command->numbers = {value};
    return Status::OK;
}

Status
LineParser::McNodeAssociate()
{
    if (!m_target.pre)
    {
        return Unsupported("this switch has no packet replication engine for the CLI");
    }
    if (!Exactly(2))
    {
        return Status::ERROR;
    }
    Status s = Int(m_args[0], 32, "Bad format for multicast group id");
    if (s == Status::OK)
    {
        s = Int(m_args[1], 32, "Bad format for node handle");
    }
    if (s == Status::OK)
    {
        m_command->op = Op::MC_NODE_ASSOCIATE;
    }
    return s;
}

Status
LineParser::McSetLagMembership()
{
    if (!m_target.pre)
    {
        return Unsupported("this switch has no packet replication engine for the CLI");
    }
    if (!AtLeast(2))
    {
        return Status::ERROR;
    }
    PyInteger lag;
    if (!ParsePyInt(m_args[0], 10, &lag))
    {
        return Error("Bad format for lag index");
    }
    Status s = ParsePortMap(1, m_args.size(), "lag", &m_command->ports);
    if (s != Status::OK)
    {
        return s;
    }
    int64_t value = 0;
    if (!FitsThrift(lag, 16, &value))
    {
        return Unsupported("the lag index " + m_args[0] + " does not fit the CLI's Thrift call");
    }
    m_command->op = Op::MC_SET_LAG_MEMBERSHIP;
    m_command->numbers = {value};
    return Status::OK;
}

Status
LineParser::MirroringAdd(bool multicast)
{
    if (!m_target.service)
    {
        return Unsupported("this switch has no Thrift service for it");
    }
    if (m_target.cli == P4FlowTableLoader::Cli::PSA_SWITCH)
    {
        // psa_switch_CLI ends at any error of its own commands (its error
        // handler names an exception that it does not import), and its
        // mirroring_add reads two arguments without checking their number
        if (m_args.size() != 2)
        {
            return Unsupported("psa_switch_CLI stops at it");
        }
    }
    else if (!Exactly(2))
    {
        return Status::ERROR;
    }
    Status s = ParseInt(m_args[0], "mirror_id", 32);
    if (s == Status::OK)
    {
        s = ParseInt(m_args[1], multicast ? "mgrp" : "egress_port", 32);
    }
    if (s == Status::ERROR && m_target.cli == P4FlowTableLoader::Cli::PSA_SWITCH)
    {
        return Unsupported("psa_switch_CLI stops at it");
    }
    if (s == Status::OK)
    {
        m_command->op = multicast ? Op::MIRRORING_ADD_MC : Op::MIRRORING_ADD;
    }
    return s;
}

Status
LineParser::MirroringDelete()
{
    // psa_switch_CLI calls an RPC that the "psa_switch" service does not have
    if (!m_target.service || m_target.cli != P4FlowTableLoader::Cli::SIMPLE_SWITCH)
    {
        return Unsupported("only simple_switch_CLI runs it on this switch");
    }
    if (!Exactly(1))
    {
        return Status::ERROR;
    }
    Status s = ParseInt(m_args[0], "mirror_id", 32);
    if (s == Status::OK)
    {
        m_command->op = Op::MIRRORING_DELETE;
    }
    return s;
}

Status
LineParser::SetQueue(bool rate)
{
    if (!m_target.service)
    {
        return Unsupported("this switch has no Thrift service for it");
    }
    if (!m_target.queues)
    {
        // The CLI's call changes nothing on this switch
        return Unsupported("this switch has no egress queues");
    }
    const bool psa = (m_target.cli == P4FlowTableLoader::Cli::PSA_SWITCH);
    if (m_args.empty())
    {
        if (psa)
        {
            return Unsupported("psa_switch_CLI stops at it");
        }
        return Error("Insufficient number of args");
    }
    // simple_switch_CLI: <value> [<port> [<priority>]]; psa_switch_CLI: <value> [<port>]
    const size_t used = std::min(m_args.size(), psa ? size_t{2} : size_t{3});
    Status s = ParseInt(m_args[0], rate ? "rate_pps" : "nb_pkts", rate ? 64 : 32);
    if (s == Status::OK && used >= 2)
    {
        s = ParseInt(m_args[1], "egress_port", 32);
    }
    if (s == Status::OK && used == 3)
    {
        s = ParseInt(m_args[2], "priority", 32);
    }
    if (s == Status::ERROR && psa)
    {
        return Unsupported("psa_switch_CLI stops at it");
    }
    if (s != Status::OK)
    {
        return s;
    }
    if (used == 3 && (m_command->numbers[2] < 0 ||
                      static_cast<uint64_t>(m_command->numbers[2]) >= m_target.priorities))
    {
        // The queues throw std::out_of_range, which ends the CLI
        return Unsupported("priority " + m_args[2] + " is not a queue of the switch");
    }
    m_command->op = rate ? Op::QUEUE_RATE : Op::QUEUE_DEPTH;
    return Status::OK;
}

/// The rates <rate>:<burst> of m_args from \p first
Status
LineParser::ParseRates(size_t first)
{
    bool tooLarge = false;
    for (size_t i = first; i < m_args.size(); i++)
    {
        std::vector<std::string> parts = SplitPy(m_args[i], ":");
        double rate = 0;
        PyInteger burst;
        if (parts.size() != 2 || !ParsePyFloat(parts[0], &rate) ||
            !ParsePyInt(parts[1], 10, &burst))
        {
            return Error("Error while parsing rates");
        }
        int64_t value = 0;
        tooLarge = tooLarge || !FitsThrift(burst, 32, &value);
        // The handler casts the i32 to size_t
        m_command->rates.push_back(
            bm::Meter::rate_config_t::make(rate, static_cast<size_t>(static_cast<int32_t>(value))));
    }
    if (tooLarge)
    {
        return Unsupported("a burst size does not fit the CLI's Thrift call");
    }
    return Status::OK;
}

Status
LineParser::MeterArraySetRates()
{
    if (!AtLeast(1))
    {
        return Status::ERROR;
    }
    std::string full = Program::Lookup(m_program.meterSuffixes, m_args[0]);
    if (full.empty())
    {
        return Error("Invalid meter name (" + m_args[0] + ")");
    }
    const Program::Meter& meter = m_program.meters.at(full);
    if (meter.rateCount < 0)
    {
        return Unsupported("the meter has no rate_count (the CLI ends)");
    }
    if (m_args.size() - 1 != static_cast<size_t>(meter.rateCount))
    {
        return Error("Invalid number of rates, expected " + std::to_string(meter.rateCount) +
                     " but got " + Str(m_args.size() - 1));
    }
    Status s = ParseRates(1);
    if (s == Status::OK)
    {
        m_command->op = Op::METER_ARRAY_SET_RATES;
        m_command->name = meter.name;
    }
    return s;
}

Status
LineParser::MeterSetRates()
{
    if (!AtLeast(2))
    {
        return Status::ERROR;
    }
    std::string full = Program::Lookup(m_program.meterSuffixes, m_args[0]);
    if (full.empty())
    {
        return Error("Invalid meter name (" + m_args[0] + ")");
    }
    const Program::Meter& meter = m_program.meters.at(full);
    PyInteger index;
    if (!ParsePyInt(m_args[1], 10, &index))
    {
        return Error("Bad format for index");
    }
    if (meter.rateCount < 0)
    {
        return Unsupported("the meter has no rate_count (the CLI ends)");
    }
    if (m_args.size() - 2 != static_cast<size_t>(meter.rateCount))
    {
        return Error("Invalid number of rates, expected " + std::to_string(meter.rateCount) +
                     " but got " + Str(m_args.size() - 2));
    }
    Status s = ParseRates(2);
    if (s != Status::OK)
    {
        return s;
    }
    if (meter.direct && !meter.binding)
    {
        return Unsupported("the direct meter has no table");
    }
    int64_t value = 0;
    if (!FitsThrift(index, 32, &value))
    {
        return Unsupported("the index " + m_args[1] + " does not fit the CLI's Thrift call");
    }
    m_command->op = meter.direct ? Op::TABLE_METER_SET_RATES : Op::METER_SET_RATES;
    m_command->name = meter.direct ? meter.table : meter.name;
    m_command->numbers = {value};
    return Status::OK;
}

Status
LineParser::RegisterWrite()
{
    if (!Exactly(3))
    {
        return Status::ERROR;
    }
    std::string full = Program::Lookup(m_program.registerSuffixes, m_args[0]);
    if (full.empty())
    {
        return Error("Invalid register name (" + m_args[0] + ")");
    }
    PyInteger index;
    PyInteger value;
    if (!ParsePyInt(m_args[1], 10, &index))
    {
        return Error("Bad format for index");
    }
    if (!ParsePyInt(m_args[2], 10, &value))
    {
        return Error("Bad format for value, must be an integer");
    }
    int64_t i = 0;
    int64_t v = 0;
    if (!FitsThrift(index, 32, &i) || !FitsThrift(value, 64, &v))
    {
        return Unsupported("a number does not fit the CLI's Thrift call");
    }
    m_command->op = Op::REGISTER_WRITE;
    m_command->name = full;
    m_command->numbers = {i, v};
    return Status::OK;
}

Status
LineParser::CounterWrite()
{
    if (!Exactly(4))
    {
        return Status::ERROR;
    }
    std::string full = Program::Lookup(m_program.counterSuffixes, m_args[0]);
    if (full.empty())
    {
        return Error("Invalid counter name (" + m_args[0] + ")");
    }
    const Program::Counter& counter = m_program.counters.at(full);
    PyInteger numbers[3];
    const char* what[3] = {"index", "packets", "bytes"};
    for (size_t i = 0; i < 3; i++)
    {
        if (!ParsePyInt(m_args[i + 1], 10, &numbers[i]))
        {
            return Error(std::string("Bad format for ") + what[i]);
        }
    }
    int64_t values[3] = {0, 0, 0};
    if (!FitsThrift(numbers[0], 32, &values[0]) || !FitsThrift(numbers[1], 64, &values[1]) ||
        !FitsThrift(numbers[2], 64, &values[2]))
    {
        return Unsupported("a number does not fit the CLI's Thrift call");
    }
    m_command->op = counter.direct ? Op::TABLE_COUNTER_WRITE : Op::COUNTER_WRITE;
    // A counter array goes by the name as the line gives it, a direct counter by its table
    m_command->name = counter.direct ? counter.table : m_args[0];
    m_command->numbers = {values[0], values[1], values[2]};
    return Status::OK;
}

} // namespace

// ---------------------------------------------------------------------------
// P4FlowTableLoader
// ---------------------------------------------------------------------------

P4FlowTableLoader::P4FlowTableLoader(const std::string& programJson, const Target& target)
    : m_target(target),
      m_program(std::make_unique<Program>())
{
    try
    {
        m_program->Read(programJson, target.cli);
    }
    catch (const std::exception&)
    {
        // jsoncpp throws on a value of an unexpected type
        m_program->usable = false;
    }
}

P4FlowTableLoader::~P4FlowTableLoader() = default;

P4FlowTableLoader::Target
P4FlowTableLoader::TargetOf(P4SwitchCore& core)
{
    Target target;
    const bool lagPre = core.get_cxt_component<bm::McSimplePreLAG>(0) != nullptr;
    if (auto* v1model = dynamic_cast<P4CoreV1model*>(&core))
    {
        target.cli = Cli::SIMPLE_SWITCH;
        target.pre = lagPre;
        target.service = true;
        target.queues = true;
        target.priorities = v1model->GetNQueuesPerPort();
    }
    else if (auto* psa = dynamic_cast<P4CorePsa*>(&core))
    {
        target.cli = Cli::PSA_SWITCH;
        target.pre = lagPre;
        target.service = true;
        target.queues = true;
        target.priorities = psa->GetNQueuesPerPort();
    }
    else if (dynamic_cast<P4PnaNic*>(&core))
    {
        // bm_CLI uses the "simple_pre" service, which the loader does not run
        target.cli = Cli::BM;
    }
    else
    {
        // The pipeline core: simple_switch_CLI; the "simple_switch" service
        // without egress queues
        target.cli = Cli::SIMPLE_SWITCH;
        target.pre = lagPre;
        target.service = true;
    }
    return target;
}

std::string
P4FlowTableLoader::CliName(Cli cli)
{
    switch (cli)
    {
    case Cli::SIMPLE_SWITCH:
        return "simple_switch_CLI";
    case Cli::PSA_SWITCH:
        return "psa_switch_CLI";
    case Cli::BM:
        return "bm_CLI";
    }
    return "";
}

std::string
P4FlowTableLoader::Parse(const std::vector<Line>& lines, std::string* command)
{
    m_commands.clear();
    if (lines.empty())
    {
        return "";
    }
    if (!m_program->usable)
    {
        if (command)
        {
            *command = "the P4 program";
        }
        return "the runtime CLI does not read this P4 program as P4sim expects";
    }
    m_commands.reserve(lines.size());
    for (const Line& line : lines)
    {
        Command parsed;
        parsed.line = line;
        std::string name;
        std::string why;
        if (LineParser(*m_program, m_target, &parsed).Parse(line.second, &name, &why) ==
            Status::UNSUPPORTED)
        {
            m_commands.clear();
            if (command)
            {
                *command = name;
            }
            return "line " + std::to_string(line.first) + ": " + name + ": " + why;
        }
        m_commands.push_back(std::move(parsed));
    }
    return "";
}

bool
P4FlowTableLoader::Apply(P4SwitchCore& core, const Report& report) const
{
    // The calls of the Thrift handlers, on the switch as they see it
    bm::SwitchWContexts& sw = core;
    std::shared_ptr<bm::McSimplePreLAG> pre = core.get_cxt_component<bm::McSimplePreLAG>(0);
    auto* v1model = dynamic_cast<P4CoreV1model*>(&core);
    auto* psa = dynamic_cast<P4CorePsa*>(&core);
    bool failed = false;
    auto fail = [&](const Command& c, const std::string& error) {
        failed = true;
        report(c.line, error);
    };
    // Thrift carries these numbers as i32; the handlers convert them
    auto i32 = [](int64_t n) { return static_cast<int32_t>(n); };
    auto size = [&](int64_t n) { return static_cast<size_t>(i32(n)); };

    for (const Command& c : m_commands)
    {
        switch (c.op)
        {
        case Op::ERROR:
            fail(c, c.error);
            break;
        case Op::TABLE_ADD: {
            bm::ActionData data;
            for (const std::string& d : c.data)
            {
                data.push_back_action_data(d.data(), static_cast<int>(d.size()));
            }
            bm::entry_handle_t handle = 0;
            bm::MatchErrorCode rc = sw.mt_add_entry(0,
                                                    c.name,
                                                    c.key,
                                                    c.action,
                                                    std::move(data),
                                                    &handle,
                                                    i32(c.numbers[0]));
            if (rc != bm::MatchErrorCode::SUCCESS)
            {
                fail(c, TableError(rc));
            }
            break;
        }
        case Op::TABLE_SET_DEFAULT: {
            bm::ActionData data;
            for (const std::string& d : c.data)
            {
                data.push_back_action_data(d.data(), static_cast<int>(d.size()));
            }
            bm::MatchErrorCode rc = sw.mt_set_default_action(0, c.name, c.action, std::move(data));
            if (rc != bm::MatchErrorCode::SUCCESS)
            {
                fail(c, TableError(rc));
            }
            break;
        }
        case Op::TABLE_SET_TIMEOUT: {
            bm::MatchErrorCode rc =
                sw.mt_set_entry_ttl(0,
                                    c.name,
                                    static_cast<bm::entry_handle_t>(i32(c.numbers[0])),
                                    static_cast<unsigned int>(i32(c.numbers[1])));
            if (rc != bm::MatchErrorCode::SUCCESS)
            {
                fail(c, TableError(rc));
            }
            break;
        }
        case Op::MC_MGRP_CREATE: {
            bm::McSimplePre::mgrp_hdl_t handle = 0;
            auto rc = pre->mc_mgrp_create(static_cast<bm::McSimplePre::mgrp_t>(i32(c.numbers[0])),
                                          &handle);
            if (rc != bm::McSimplePre::SUCCESS)
            {
                fail(c, PreError(rc));
            }
            break;
        }
        case Op::MC_NODE_CREATE: {
            bm::McSimplePre::l1_hdl_t handle = 0;
            auto rc = pre->mc_node_create(static_cast<bm::McSimplePre::rid_t>(i32(c.numbers[0])),
                                          bm::McSimplePre::PortMap(c.ports),
                                          bm::McSimplePre::PortMap(c.lags),
                                          &handle);
            if (rc != bm::McSimplePre::SUCCESS)
            {
                fail(c, PreError(rc));
            }
            break;
        }
        case Op::MC_NODE_ASSOCIATE: {
            auto rc =
                pre->mc_node_associate(static_cast<bm::McSimplePre::mgrp_hdl_t>(i32(c.numbers[0])),
                                       static_cast<bm::McSimplePre::l1_hdl_t>(i32(c.numbers[1])));
            if (rc != bm::McSimplePre::SUCCESS)
            {
                fail(c, PreError(rc));
            }
            break;
        }
        case Op::MC_SET_LAG_MEMBERSHIP: {
            auto rc = pre->mc_set_lag_membership(
                static_cast<bm::McSimplePreLAG::lag_id_t>(static_cast<int16_t>(c.numbers[0])),
                bm::McSimplePre::PortMap(c.ports));
            if (rc != bm::McSimplePre::SUCCESS)
            {
                fail(c, PreError(rc));
            }
            break;
        }
        case Op::MIRRORING_ADD:
        case Op::MIRRORING_ADD_MC: {
            P4SwitchCore::MirroringSessionConfig session{};
            if (c.op == Op::MIRRORING_ADD)
            {
                session.egress_port = static_cast<uint32_t>(i32(c.numbers[1]));
                session.egress_port_valid = true;
            }
            else
            {
                session.mgid = static_cast<unsigned int>(i32(c.numbers[1]));
                session.mgid_valid = true;
            }
            // As in the handlers, an ID out of range adds no session and no error
            core.AddMirroringSession(i32(c.numbers[0]), session);
            break;
        }
        case Op::MIRRORING_DELETE:
            if (!core.DeleteMirroringSession(i32(c.numbers[0])))
            {
                fail(c, "Invalid mirroring operation (SESSION_NOT_FOUND)");
            }
            break;
        case Op::QUEUE_DEPTH:
        case Op::QUEUE_RATE: {
            auto set = [&](auto* target) {
                const size_t n = c.numbers.size();
                const bool rate = (c.op == Op::QUEUE_RATE);
                const uint64_t pps = static_cast<uint64_t>(c.numbers[0]);
                const size_t depth = static_cast<uint32_t>(i32(c.numbers[0]));
                if (n == 3)
                {
                    rate ? target->SetEgressPriorityQueueRate(size(c.numbers[1]),
                                                              size(c.numbers[2]),
                                                              pps)
                         : target->SetEgressPriorityQueueDepth(size(c.numbers[1]),
                                                               size(c.numbers[2]),
                                                               depth);
                }
                else if (n == 2)
                {
                    rate ? target->SetEgressQueueRate(size(c.numbers[1]), pps)
                         : target->SetEgressQueueDepth(size(c.numbers[1]), depth);
                }
                else
                {
                    rate ? target->SetAllEgressQueueRates(pps)
                         : target->SetAllEgressQueueDepths(depth);
                }
            };
            if (v1model)
            {
                set(v1model);
            }
            else if (psa)
            {
                set(psa);
            }
            break;
        }
        case Op::METER_ARRAY_SET_RATES: {
            auto rc = sw.meter_array_set_rates(0, c.name, c.rates);
            if (rc != bm::Meter::MeterErrorCode::SUCCESS)
            {
                fail(c, MeterError(rc));
            }
            break;
        }
        case Op::METER_SET_RATES: {
            auto rc = sw.meter_set_rates(0, c.name, size(c.numbers[0]), c.rates);
            if (rc != bm::Meter::MeterErrorCode::SUCCESS)
            {
                fail(c, MeterError(rc));
            }
            break;
        }
        case Op::TABLE_METER_SET_RATES: {
            bm::MatchErrorCode rc =
                sw.mt_set_meter_rates(0,
                                      c.name,
                                      static_cast<bm::entry_handle_t>(i32(c.numbers[0])),
                                      c.rates);
            if (rc != bm::MatchErrorCode::SUCCESS)
            {
                fail(c, TableError(rc));
            }
            break;
        }
        case Op::REGISTER_WRITE: {
            auto rc = sw.register_write(0, c.name, size(c.numbers[0]), bm::Data(c.numbers[1]));
            if (rc != bm::Register::RegisterErrorCode::SUCCESS)
            {
                fail(c, RegisterError(rc));
            }
            break;
        }
        case Op::COUNTER_WRITE: {
            auto rc = sw.write_counters(0,
                                        c.name,
                                        size(c.numbers[0]),
                                        static_cast<uint64_t>(c.numbers[2]),
                                        static_cast<uint64_t>(c.numbers[1]));
            if (rc != bm::Counter::CounterErrorCode::SUCCESS)
            {
                fail(c, CounterError(rc));
            }
            break;
        }
        case Op::TABLE_COUNTER_WRITE: {
            bm::MatchErrorCode rc =
                sw.mt_write_counters(0,
                                     c.name,
                                     static_cast<bm::entry_handle_t>(i32(c.numbers[0])),
                                     static_cast<uint64_t>(c.numbers[2]),
                                     static_cast<uint64_t>(c.numbers[1]));
            if (rc != bm::MatchErrorCode::SUCCESS)
            {
                fail(c, TableError(rc));
            }
            break;
        }
        }
    }
    return failed;
}

} // namespace ns3
