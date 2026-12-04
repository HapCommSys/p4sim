/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

#ifndef P4_FLOW_TABLE_LOADER_H
#define P4_FLOW_TABLE_LOADER_H

#include <bm/bm_sim/match_units.h>
#include <bm/bm_sim/meters.h>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#undef LOG_INFO
#undef LOG_ERROR
#undef LOG_DEBUG
#undef LOG_WARN
#undef LOG_LOGIC

namespace ns3
{

class P4SwitchCore;

/**
 * @ingroup p4sim
 * @brief Runs the commands of a flow-table file (the FlowTablePath attribute)
 * in the process, as the runtime CLI of the switch would.
 *
 * The runtime CLIs of BMv2 1.15.8 (simple_switch_CLI for v1model and the
 * pipeline core, psa_switch_CLI for PSA, bm_CLI for PNA) are Python programs
 * that talk to the switch over Thrift. The loader reads the commands the same
 * way: the names of tables, actions, meters, counters and registers, also
 * their unique suffixes, from the switch's P4 program; the values as the CLI's
 * parse_param() does (decimal, 0x hex, IPv4, IPv6 and MAC addresses by field
 * width; lpm value/length, ternary value&&&mask, range lo->hi, the priority
 * of ternary and range tables). It then makes the BMv2 calls that the CLI's
 * Thrift calls make, in the same order, so handles (mc_node_create, table
 * entries) get the same numbers. A command that the CLI rejects gets the CLI's
 * message.
 *
 * Commands: table_add, table_set_default, table_set_timeout, mc_mgrp_create,
 * mc_node_create, mc_node_associate, mc_set_lag_membership, meter_set_rates,
 * meter_array_set_rates, counter_write, register_write, on v1model, PSA and
 * the pipeline core mirroring_add and mirroring_add_mc, on v1model and PSA
 * set_queue_depth and set_queue_rate, on v1model and the pipeline core
 * mirroring_delete. Parse() reads the whole file first: if a line
 * holds another command, or anything that the CLI would not survive (it stops
 * there and skips the rest of the file), Parse() names it and the caller runs
 * the whole file in the CLI instead, so that nothing changes.
 */
class P4FlowTableLoader
{
  public:
    /// The runtime CLI that the loader stands in for
    enum class Cli
    {
        SIMPLE_SWITCH, //!< simple_switch_CLI (v1model, pipeline core)
        PSA_SWITCH,    //!< psa_switch_CLI (PSA)
        BM,            //!< bm_CLI (PNA)
    };

    /// The switch, as far as the commands of its CLI depend on it
    struct Target
    {
        Cli cli{Cli::SIMPLE_SWITCH}; //!< its runtime CLI
        bool pre{false};             //!< it has the packet replication engine that the CLI uses
        bool service{false};         //!< it has the CLI's own Thrift service (mirroring, queues)
        bool queues{false};          //!< it has egress queues for the service's queue commands
        size_t priorities{0};        //!< priority queues per port (set_queue_depth with a priority)
    };

    /// A line of the file: its number and the command
    using Line = std::pair<uint32_t, std::string>;

    /// Called for a command that fails: the line and the message the CLI prints
    using Report = std::function<void(const Line& line, const std::string& error)>;

    /**
     * @brief Read the P4 program as the CLI does when it starts
     * @param programJson the BMv2 JSON that the switch runs
     * @param target the switch
     */
    P4FlowTableLoader(const std::string& programJson, const Target& target);
    ~P4FlowTableLoader();

    /**
     * @brief The target of a switch core
     * @param core the core
     * @return its CLI and what it offers
     */
    static Target TargetOf(P4SwitchCore& core);

    /**
     * @brief The name of a runtime CLI
     * @param cli the CLI
     * @return e.g. "simple_switch_CLI"
     */
    static std::string CliName(Cli cli);

    /**
     * @brief Parse the commands of a file
     * @param lines its commands, without empty lines and comments
     * @param command if not null, set to the command of the line that only
     *        the CLI can run
     * @return empty if the loader can run every command as the CLI would;
     *         otherwise why not, with the line and its command
     */
    std::string Parse(const std::vector<Line>& lines, std::string* command = nullptr);

    /**
     * @brief Run the parsed commands on a switch, in their order
     * @param core the switch, of the target given to the constructor
     * @param report called for each command that fails
     * @return whether a command failed
     */
    bool Apply(P4SwitchCore& core, const Report& report) const;

    /// The resources of the P4 program, as the CLI's load_json_str() reads them
    struct Program;
    /// A parsed command
    struct Command;

    P4FlowTableLoader(const P4FlowTableLoader&) = delete;
    P4FlowTableLoader& operator=(const P4FlowTableLoader&) = delete;

  private:
    Target m_target;                    //!< the switch
    std::unique_ptr<Program> m_program; //!< its P4 program
    std::vector<Command> m_commands;    //!< the parsed commands, in file order
};

} // namespace ns3

#endif // P4_FLOW_TABLE_LOADER_H
