// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

/*
 * The in-process flow-table loader (P4FlowTableLoader, FlowTableLoader Auto)
 * against BMv2's runtime CLI (FlowTableLoader Cli). Each test loads one flow
 * table into two switches, one each way, reads back everything that the
 * commands can change (flow-table-dump.h) and compares it, with the errors that
 * the two ways print. p4src/flow_table/flowtable_v1model.txt holds every
 * command, match kind and value format that the loader runs, and the errors of
 * the CLI; the other files cover PSA, its externs, PNA and the pipeline core.
 * A file with a command that only the CLI runs, or a value that ends the CLI,
 * goes to the CLI as a whole.
 */

#include "flow-table-dump.h"

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/p4-runtime-api.h"
#include "ns3/p4-switch-net-device.h"
#include "ns3/p4sim-ns3-compat.h"
#include "ns3/test.h"

#include <fstream>
#include <iostream>
#include <sstream>
#include <tuple>

using namespace ns3;
using namespace ns3::flowtabledump;

namespace
{

/// A switch that loaded a flow table, and what it printed on stderr meanwhile
struct Loaded
{
    Ptr<P4SwitchNetDevice> sw; //!< the switch
    std::string errors;        //!< what it printed on stderr, without its own warnings
    std::string dump;          //!< DumpSwitch()
    bool thrift{false};        //!< its Thrift server runs (a runtime CLI ran)
};

/// A switch of architecture \p arch with \p json and \p flowTable, loaded by \p loader
Loaded
Load(uint32_t arch,
     const std::string& json,
     const std::string& flowTable,
     const std::string& loader)
{
    std::ostringstream errors;
    std::streambuf* cerrBuffer = std::cerr.rdbuf(errors.rdbuf());
    Ptr<Node> node = CreateObject<Node>();
    Ptr<P4SwitchNetDevice> sw = CreateObject<P4SwitchNetDevice>();
    sw->SetAttribute("P4SwitchArch", UintegerValue(arch));
    sw->SetAttribute("JsonPath", StringValue(json));
    sw->SetAttribute("FlowTablePath", StringValue(flowTable));
    sw->SetAttribute("FlowTableLoader", StringValue(loader));
    node->AddDevice(sw);
    sw->Initialize();
    std::cerr.rdbuf(cerrBuffer);
    Loaded loaded;
    loaded.sw = sw;
    // The switch's own warnings ("P4sim warning: switch <n>: ...", such as the
    // one for a direct meter on the wall clock) are not about the flow table,
    // and the two switches have different numbers
    std::istringstream lines(errors.str());
    for (std::string line; std::getline(lines, line);)
    {
        if (line.rfind("P4sim warning: switch ", 0) != 0)
        {
            loaded.errors += line + "\n";
        }
    }
    loaded.dump = DumpSwitch(*sw->GetCore());
    loaded.thrift = sw->GetCore()->IsThriftServerStarted();
    return loaded;
}

/// Write \p text to a file
void
WriteFile(const std::string& path, const std::string& text)
{
    std::ofstream(path) << text;
}

/// The lines of \p path without those that start with one of \p prefixes
std::string
WithoutCommands(const std::string& path, const std::vector<std::string>& prefixes)
{
    std::ifstream in(path);
    std::string text;
    for (std::string line; std::getline(in, line);)
    {
        bool drop = false;
        for (const std::string& prefix : prefixes)
        {
            drop = drop || line.rfind(prefix, 0) == 0;
        }
        text += (drop ? "# (dropped)" : line) + "\n";
    }
    return text;
}

/// The lines of \p dump that do not start with \p prefix
std::string
WithoutLines(const std::string& dump, const std::string& prefix)
{
    std::istringstream in(dump);
    std::string text;
    for (std::string line; std::getline(in, line);)
    {
        if (line.rfind(prefix, 0) != 0)
        {
            text += line + "\n";
        }
    }
    return text;
}

/// The multicast groups, nodes and LAGs of \p sw
std::string
Multicast(Ptr<P4SwitchNetDevice> sw)
{
    return sw->GetCore()->get_cxt_component<bm::McSimplePreLAG>(0)->mc_get_entries();
}

} // namespace

/**
 * \ingroup p4sim-tests
 * A flow table gives the same switch in the process as in the runtime CLI:
 * the same table entries (handles, keys, priorities, timeouts, actions, data,
 * direct counters and meters), default entries, multicast groups, nodes and
 * LAGs, mirroring sessions, queue depths and rates, registers, counters and
 * meters, and the same errors, with the same file and line. The in-process
 * load starts no Thrift server, the CLI does.
 */
class FlowTableEquivalenceTestCase : public TestCase
{
  public:
    /**
     * \param name the name of the test
     * \param arch P4SwitchArch
     * \param json the P4 program, relative to the test folder
     * \param flowTable the flow table, relative to the test folder
     * \param drop the commands to drop from the flow table (the pipeline core
     *        has no egress queues)
     */
    FlowTableEquivalenceTestCase(const std::string& name,
                                 uint32_t arch,
                                 const std::string& json,
                                 const std::string& flowTable,
                                 const std::vector<std::string>& drop = {})
        : TestCase(name),
          m_arch(arch),
          m_json(json),
          m_flowTable(flowTable),
          m_drop(drop)
    {
    }

  private:
    void DoRun() override
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        std::string json = CreateDataDirFilename(m_json);
        std::string flowTable = CreateDataDirFilename(m_flowTable);
        if (!m_drop.empty())
        {
            std::string filtered = CreateTempDirFilename("flowtable_filtered.txt");
            WriteFile(filtered, WithoutCommands(flowTable, m_drop));
            flowTable = filtered;
        }
        Loaded cli = Load(m_arch, json, flowTable, "Cli");
        Loaded process = Load(m_arch, json, flowTable, "Auto");

        NS_TEST_EXPECT_MSG_EQ(cli.thrift, true, "The CLI did not run");
        NS_TEST_EXPECT_MSG_EQ(process.thrift,
                              false,
                              "The file went to the CLI: " << process.errors);
        NS_TEST_EXPECT_MSG_EQ(FirstDifference(cli.dump, process.dump), "", "The switches differ");
        NS_TEST_EXPECT_MSG_EQ(FirstDifference(cli.errors, process.errors), "", "The errors differ");
        NS_TEST_EXPECT_MSG_NE(cli.errors.find(flowTable + ":"),
                              std::string::npos,
                              "The flow table should have errors");
    }

    void DoTeardown() override
    {
        Simulator::Destroy();
    }

    uint32_t m_arch;                 //!< P4SwitchArch
    std::string m_json;              //!< the P4 program
    std::string m_flowTable;         //!< the flow table
    std::vector<std::string> m_drop; //!< commands to drop
};

/**
 * \ingroup p4sim-tests
 * A key of match kind "valid" (P4_14; p4c writes isValid() as an exact key on
 * $valid$): a copy of flow_table_v1model.json whose keyless table gets the
 * validity of the IPv4 header as its key.
 */
class FlowTableValidKeyTestCase : public TestCase
{
  public:
    FlowTableValidKeyTestCase()
        : TestCase("v1model: a key of match kind valid")
    {
    }

  private:
    void DoRun() override
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        Json::Value root;
        Json::CharReaderBuilder builder;
        std::string errors;
        std::ifstream in(CreateDataDirFilename("p4src/flow_table/flow_table_v1model.json"));
        NS_TEST_ASSERT_MSG_EQ(Json::parseFromStream(builder, in, &root, &errors), true, errors);
        for (Json::Value& pipeline : root["pipelines"])
        {
            for (Json::Value& table : pipeline["tables"])
            {
                if (table["name"].asString() == "MyIngress.t_keyless")
                {
                    Json::Value key(Json::objectValue);
                    key["match_type"] = "valid";
                    key["name"] = "hdr.ipv4.$valid$";
                    key["target"] = "ipv4";
                    key["mask"] = Json::Value::null;
                    table["key"].append(key);
                }
            }
        }
        std::string json = CreateTempDirFilename("flow_table_valid.json");
        std::ofstream(json) << Json::writeString(Json::StreamWriterBuilder(), root);
        std::string flowTable = CreateTempDirFilename("flowtable_valid.txt");
        WriteFile(flowTable,
                  "table_add t_keyless forward 1 => 3\n"
                  "table_add t_keyless drop 0 =>\n"
                  "table_add t_keyless forward 1 => 4\n"
                  "table_add t_keyless forward => 5\n");

        Loaded cli = Load(P4SWITCH_ARCH_V1MODEL, json, flowTable, "Cli");
        Loaded process = Load(P4SWITCH_ARCH_V1MODEL, json, flowTable, "Auto");
        NS_TEST_EXPECT_MSG_EQ(process.thrift, false, "The file went to the CLI");
        NS_TEST_EXPECT_MSG_NE(cli.dump.find("key VALID:01"),
                              std::string::npos,
                              "No entry with a valid key:\n"
                                  << cli.dump << cli.errors);
        NS_TEST_EXPECT_MSG_EQ(FirstDifference(cli.dump, process.dump), "", "The switches differ");
        NS_TEST_EXPECT_MSG_EQ(FirstDifference(cli.errors, process.errors), "", "The errors differ");
    }

    void DoTeardown() override
    {
        Simulator::Destroy();
    }
};

/**
 * \ingroup p4sim-tests
 * A file with a command that the loader does not run, or with a value at
 * which the CLI ends (an IPv4 byte above 255), goes to the CLI as a whole,
 * with a warning that names the command: the switch is the same as with
 * FlowTableLoader Cli, also where the CLI stops and skips the rest. So does a
 * queue command for the pipeline core, which has no egress queues: the CLI's
 * calls change nothing there. The warning comes once per command in a process,
 * so no other test of this suite may fall back on these three commands.
 */
class FlowTableFallbackTestCase : public TestCase
{
  public:
    FlowTableFallbackTestCase()
        : TestCase("A file with a command that only the CLI runs goes to the CLI")
    {
    }

  private:
    void DoRun() override
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        std::string json = CreateDataDirFilename("p4src/flow_table/flow_table_v1model.json");
        // (the command, P4SwitchArch, the flow table)
        const std::vector<std::tuple<std::string, uint32_t, std::string>> cases = {
            {"counter_reset",
             P4SWITCH_ARCH_V1MODEL,
             "table_add t_lpm forward 10.0.0.0/8 => 1\n"
             "counter_reset MyIngress.frames\n"
             "table_add t_lpm forward 10.1.0.0/16 => 2\n"},
            {"table_add",
             P4SWITCH_ARCH_V1MODEL,
             "table_add t_lpm forward 10.0.0.0/8 => 1\n"
             "table_add t_lpm forward 300.0.0.0/8 => 2\n"
             "table_add t_lpm forward 10.1.0.0/16 => 3\n"},
            // Each of the six queue calls of the "simple_switch" service
            {"set_queue_depth",
             P4SWITCH_ARCH_PIPELINE,
             "table_add t_lpm forward 10.0.0.0/8 => 1\n"
             "set_queue_depth 64\n"
             "table_add t_lpm forward 10.1.0.0/16 => 2\n"
             "set_queue_depth 64 1\n"
             "set_queue_depth 64 1 0\n"
             "set_queue_rate 1000\n"
             "set_queue_rate 1000 1\n"
             "set_queue_rate 1000 1 0\n"
             "table_add t_lpm forward 10.2.0.0/16 => 3\n"},
        };
        for (const auto& [command, arch, text] : cases)
        {
            std::string flowTable = CreateTempDirFilename("flowtable_" + command + ".txt");
            WriteFile(flowTable, text);
            Loaded cli = Load(arch, json, flowTable, "Cli");
            Loaded process = Load(arch, json, flowTable, "Auto");
            NS_TEST_EXPECT_MSG_EQ(process.thrift, true, command << ": the CLI did not run");
            NS_TEST_EXPECT_MSG_NE(process.errors.find("line 2: " + command + ": "),
                                  std::string::npos,
                                  command << ": no warning: " << process.errors);
            NS_TEST_EXPECT_MSG_NE(process.errors.find("simple_switch_CLI runs the whole file"),
                                  std::string::npos,
                                  command << ": no warning: " << process.errors);
            NS_TEST_EXPECT_MSG_EQ(FirstDifference(cli.dump, process.dump),
                                  "",
                                  command << ": the switches differ");
        }
    }

    void DoTeardown() override
    {
        Simulator::Destroy();
    }
};

/**
 * \ingroup p4sim-tests
 * reset_state (P4RuntimeApi::ResetState()) clears what a flow table set, also
 * the multicast groups, nodes and LAGs of the packet replication engine: the
 * switch is then the same as one without a flow table. Mirroring sessions
 * stay, as in simple_switch.
 */
class FlowTableResetTestCase : public TestCase
{
  public:
    /**
     * \param name the name of the test
     * \param arch P4SwitchArch
     */
    FlowTableResetTestCase(const std::string& name, uint32_t arch)
        : TestCase(name),
          m_arch(arch)
    {
    }

  private:
    void DoRun() override
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        std::string json = CreateDataDirFilename("p4src/flow_table/flow_table_v1model.json");
        // Without the queue commands, which reset_state does not undo on v1model
        // and which the pipeline core sends to the CLI
        std::string flowTable = CreateTempDirFilename("flowtable_reset.txt");
        WriteFile(flowTable,
                  WithoutCommands(CreateDataDirFilename("p4src/flow_table/flowtable_v1model.txt"),
                                  {"set_queue_"}));
        std::string empty = CreateTempDirFilename("flowtable_empty.txt");
        WriteFile(empty, "");
        Loaded loaded = Load(m_arch, json, flowTable, "Auto");
        Loaded fresh = Load(m_arch, json, empty, "Auto");
        NS_TEST_ASSERT_MSG_NE(Multicast(loaded.sw),
                              Multicast(fresh.sw),
                              "The flow table made no multicast group");

        P4RuntimeApi api(*loaded.sw->GetCore());
        NS_TEST_ASSERT_MSG_EQ(api.ResetState(), 0, "reset_state failed");
        NS_TEST_EXPECT_MSG_EQ(Multicast(loaded.sw),
                              Multicast(fresh.sw),
                              "reset_state left multicast groups, nodes or LAGs");
        NS_TEST_EXPECT_MSG_EQ(
            FirstDifference(WithoutLines(DumpSwitch(*loaded.sw->GetCore()), "mirroring "),
                            WithoutLines(fresh.dump, "mirroring ")),
            "",
            "After reset_state the switch differs from one without a flow table");
    }

    void DoTeardown() override
    {
        Simulator::Destroy();
    }

    uint32_t m_arch; //!< P4SwitchArch
};

/**
 * \ingroup p4sim-tests
 * The in-process flow-table loader.
 */
class P4FlowTableLoaderTestSuite : public TestSuite
{
  public:
    P4FlowTableLoaderTestSuite()
        : TestSuite("p4-flow-table-loader", TestSuite::Type::UNIT)
    {
        const std::string v1model = "p4src/flow_table/flow_table_v1model.json";
        const std::string v1modelTable = "p4src/flow_table/flowtable_v1model.txt";
        AddTestCase(new FlowTableEquivalenceTestCase("v1model: every command and value format",
                                                     P4SWITCH_ARCH_V1MODEL,
                                                     v1model,
                                                     v1modelTable),
                    P4SIM_TEST_QUICK);
        AddTestCase(
            new FlowTableEquivalenceTestCase("pipeline core: every command but the queue ones",
                                             P4SWITCH_ARCH_PIPELINE,
                                             v1model,
                                             v1modelTable,
                                             {"set_queue_"}),
            P4SIM_TEST_QUICK);
        AddTestCase(new FlowTableEquivalenceTestCase("PSA: tables, multicast, mirroring, queues",
                                                     P4SWITCH_ARCH_PSA,
                                                     "p4src/egress_ports/egress_ports_psa.json",
                                                     "p4src/flow_table/flowtable_psa.txt"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new FlowTableEquivalenceTestCase("PSA: the Meter and Counter externs",
                                                     P4SWITCH_ARCH_PSA,
                                                     "p4src/externs/externs_psa.json",
                                                     "p4src/flow_table/flowtable_psa_externs.txt"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new FlowTableEquivalenceTestCase("PNA: tables",
                                                     P4NIC_ARCH_PNA,
                                                     "p4src/egress_ports/egress_ports_pna.json",
                                                     "p4src/flow_table/flowtable_pna.txt"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new FlowTableValidKeyTestCase, P4SIM_TEST_QUICK);
        AddTestCase(new FlowTableFallbackTestCase, P4SIM_TEST_QUICK);
        AddTestCase(new FlowTableResetTestCase("v1model: reset_state", P4SWITCH_ARCH_V1MODEL),
                    P4SIM_TEST_QUICK);
        AddTestCase(new FlowTableResetTestCase("pipeline core: reset_state, also of the "
                                               "multicast groups",
                                               P4SWITCH_ARCH_PIPELINE),
                    P4SIM_TEST_QUICK);
    }
};

/// The test suite instance
static P4FlowTableLoaderTestSuite g_p4FlowTableLoaderTestSuite;
