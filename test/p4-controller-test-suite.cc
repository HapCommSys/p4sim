// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2025 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

/*
 * P4Controller: flow entries, action profiles, meter arrays and mirroring
 * sessions on a v1model switch; flow entries on PSA, PNA and the pipeline core,
 * and mirroring sessions on PSA. Every change is read back from the switch
 * through the BMv2 runtime API or, for mirroring sessions, the API of the P4
 * core. Also the commands that simple_switch_CLI adds to the runtime CLI, through
 * the "simple_switch" Thrift service, and those of psa_switch_CLI on a PSA switch,
 * through the "psa_switch" service.
 */

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/p4-controller.h"
#include "ns3/p4-core-v1model.h"
#include "ns3/p4-runtime-api.h"
#include "ns3/p4-switch-net-device.h"
#include "ns3/p4sim-ns3-compat.h"
#include "ns3/test.h"

#include <algorithm>
#include <cstdio>
#include <fstream>

using namespace ns3;

namespace
{

/// Test case that destroys the simulator in DoTeardown(), also after a failed assertion
class P4TestCase : public TestCase
{
  protected:
    using TestCase::TestCase;

    void DoTeardown() override
    {
        Simulator::Destroy();
    }
};

/// An initialized switch without ports, of the architecture \p arch (P4SwitchArch).
/// An empty \p flowTable loads none.
Ptr<P4SwitchNetDevice>
CreateSwitch(const std::string& json,
             const std::string& flowTable,
             uint32_t arch = P4SWITCH_ARCH_V1MODEL)
{
    Ptr<Node> node = CreateObject<Node>();
    Ptr<P4SwitchNetDevice> sw = CreateObject<P4SwitchNetDevice>();
    sw->SetAttribute("P4SwitchArch", UintegerValue(arch));
    sw->SetAttribute("JsonPath", StringValue(json));
    sw->SetAttribute("FlowTablePath", StringValue(flowTable));
    sw->SetAttribute("BmLogLevel", StringValue("off"));
    node->AddDevice(sw);
    sw->Initialize();
    return sw;
}

/// Runs the shell command \p cmd; returns what it prints
std::string
RunCommand(const std::string& cmd)
{
    std::string out;
    FILE* pipe = popen(cmd.c_str(), "r");
    if (pipe == nullptr)
    {
        return out;
    }
    char buffer[256];
    while (fgets(buffer, sizeof(buffer), pipe) != nullptr)
    {
        out += buffer;
    }
    pclose(pipe);
    return out;
}

/// Runs \p cli (simple_switch_CLI, psa_switch_CLI) with \p commands on \p thriftPort;
/// returns what it prints
std::string
RunCli(const std::string& cli, int thriftPort, const std::vector<std::string>& commands)
{
    std::string cmd = "printf '%s\\n'";
    for (const std::string& command : commands)
    {
        cmd += " '" + command + "'";
    }
    return RunCommand(cmd + " | " + cli + " --thrift-port " + std::to_string(thriftPort) + " 2>&1");
}

/**
 * Deletes mirroring session \p session through the "psa_switch" Thrift service,
 * then gets and deletes it again; returns one line per call. It uses a Thrift
 * client of its own, because psa_switch_CLI's mirroring_delete calls an RPC that
 * the service does not have (BMv2 1.15.8). The client finds the Thrift modules as
 * psa_switch_CLI does, in the folder that the CLI adds to sys.path, so BMv2's Python
 * environment does not have to be active.
 */
std::string
DeletePsaMirroringSession(int thriftPort, int session)
{
    const std::string script = R"py(
import re, shutil, sys
for line in open(shutil.which("psa_switch_CLI") or "/dev/null"):
    folder = re.match(r"sys\.path\.append\(.(.+).\)", line.strip())
    if folder:
        sys.path.append(folder.group(1))
from thrift.protocol import TBinaryProtocol, TMultiplexedProtocol
from thrift.transport import TSocket, TTransport
from pswitch_runtime import PsaSwitch
from pswitch_runtime.ttypes import InvalidMirroringOperation
transport = TTransport.TBufferedTransport(TSocket.TSocket("localhost", int(sys.argv[1])))
transport.open()
client = PsaSwitch.Client(TMultiplexedProtocol.TMultiplexedProtocol(
    TBinaryProtocol.TBinaryProtocol(transport), "psa_switch"))
for rpc in [client.mirroring_session_delete, client.mirroring_session_get,
            client.mirroring_session_delete]:
    try:
        rpc(int(sys.argv[2]))
        print(rpc.__name__, "ok")
    except InvalidMirroringOperation as e:
        print(rpc.__name__, "error", e.code)
)py";
    return RunCommand("python3 -c '" + script + "' " + std::to_string(thriftPort) + " " +
                      std::to_string(session) + " 2>&1");
}

/**
 * Calls one RPC of a Thrift service on \p thriftPort: bm_get_config of
 * "standard" (what the runtime CLIs call first), or get_time_elapsed_us of
 * "simple_switch" or "psa_switch"; returns "ok" or "error <message>". The client
 * finds BMv2's Python modules as \p cli does (see DeletePsaMirroringSession()).
 */
std::string
CallThrift(const std::string& cli, int thriftPort, const std::string& service)
{
    const std::string script = R"py(
import re, shutil, sys
for line in open(shutil.which(sys.argv[1]) or "/dev/null"):
    folder = re.match(r"sys\.path\.append\(.(.+).\)", line.strip())
    if folder:
        sys.path.append(folder.group(1))
from thrift.Thrift import TApplicationException
from thrift.protocol import TBinaryProtocol, TMultiplexedProtocol
from thrift.transport import TSocket, TTransport
service = sys.argv[3]
if service == "standard":
    from bm_runtime.standard import Standard as Service
    call = lambda client: client.bm_get_config()
elif service == "simple_switch":
    from sswitch_runtime import SimpleSwitch as Service
    call = lambda client: client.get_time_elapsed_us()
else:
    from pswitch_runtime import PsaSwitch as Service
    call = lambda client: client.get_time_elapsed_us()
transport = TTransport.TBufferedTransport(TSocket.TSocket("localhost", int(sys.argv[2])))
transport.open()
client = Service.Client(TMultiplexedProtocol.TMultiplexedProtocol(
    TBinaryProtocol.TBinaryProtocol(transport), service))
try:
    call(client)
    print("ok")
except TApplicationException as e:
    print("error", e.message)
)py";
    return RunCommand("python3 -c '" + script + "' " + cli + " " + std::to_string(thriftPort) +
                      " " + service + " 2>&1");
}

/// Action data with a single value
bm::ActionData
OneValue(uint32_t value)
{
    bm::ActionData data;
    data.push_back_action_data(bm::Data(value));
    return data;
}

} // namespace

/**
 * \ingroup p4sim-tests
 * Flow entries: the flow table file is loaded (Thrift and simple_switch_CLI),
 * then an entry is added, modified and deleted.
 */
class P4ControllerFlowEntryTestCase : public P4TestCase
{
  public:
    P4ControllerFlowEntryTestCase()
        : P4TestCase("Flow entries: load, add, modify, delete")
    {
    }

  private:
    void DoRun() override
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        Ptr<P4SwitchNetDevice> sw =
            CreateSwitch(CreateDataDirFilename("p4src/simple_v1model/simple_v1model.json"),
                         CreateDataDirFilename("p4src/simple_v1model/flowtable_0.txt"));
        P4Controller controller;
        controller.RegisterSwitch(sw);
        const std::string table = "MyIngress.ipv4_nhop";
        NS_TEST_ASSERT_MSG_EQ(controller.GetTableEntryCount(0, table), 2, "Flow table not loaded");
        NS_TEST_ASSERT_MSG_EQ(controller.GetTableEntryCount(0, "MyIngress.arp_simple"),
                              2,
                              "Flow table not loaded");

        // Add 10.1.1.5 -> drop
        std::vector<bm::MatchKeyParam> key = {
            bm::MatchKeyParam(bm::MatchKeyParam::Type::EXACT, std::string("\x0a\x01\x01\x05", 4))};
        bm::entry_handle_t handle = 0;
        controller.AddFlowEntry(0, table, key, "MyIngress.drop", bm::ActionData(), handle);
        NS_TEST_ASSERT_MSG_EQ(controller.GetTableEntryCount(0, table), 3, "Entry not added");

        // Modify it to ipv4_forward(00:00:00:00:00:09, port 2) and read it back
        bm::ActionData forward;
        forward.push_back_action_data(bm::Data(0x9));
        forward.push_back_action_data(bm::Data(2));
        controller.ModifyFlowEntry(0, table, handle, "MyIngress.ipv4_forward", std::move(forward));
        bm::MatchTable::Entry e;
        bool found = sw->GetV1ModelCore()->mt_get_entry(0, table, handle, &e) ==
                     bm::MatchErrorCode::SUCCESS;
        NS_TEST_EXPECT_MSG_EQ(found && e.action_fn &&
                                  e.action_fn->get_name() == "MyIngress.ipv4_forward",
                              true,
                              "Action not modified");
        NS_TEST_EXPECT_MSG_EQ(found && e.action_data.size() == 2 &&
                                  e.action_data.get(1).get<uint32_t>() == 2,
                              true,
                              "Port not modified");

        controller.DeleteFlowEntry(0, table, handle);
        NS_TEST_EXPECT_MSG_EQ(controller.GetTableEntryCount(0, table), 2, "Entry not deleted");
    }
};

/**
 * \ingroup p4sim-tests
 * Action profile with a selector: members are added, modified, grouped and
 * deleted.
 */
class P4ControllerActionProfileTestCase : public P4TestCase
{
  public:
    P4ControllerActionProfileTestCase()
        : P4TestCase("Action profile: add, modify, group, delete members")
    {
    }

  private:
    void DoRun() override
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        Ptr<P4SwitchNetDevice> sw =
            CreateSwitch(CreateDataDirFilename("p4src/action_profile_v1model/action-profile.json"),
                         "");
        P4Controller controller;
        controller.RegisterSwitch(sw);
        P4CoreV1model* core = sw->GetV1ModelCore();
        const std::string profile = "action_profile_1"; // has a selector, so it has groups

        bm::ActionProfile::mbr_hdl_t m1 = 0;
        bm::ActionProfile::mbr_hdl_t m2 = 0;
        controller.AddActionProfileMember(0, profile, "cIngress.foo1", OneValue(0x0a0a0a01), m1);
        controller.AddActionProfileMember(0, profile, "cIngress.foo1", OneValue(0x0a0a0a02), m2);
        NS_TEST_ASSERT_MSG_EQ(controller.GetActionProfileMembers(0, profile).size(),
                              2u,
                              "Members not added");
        NS_TEST_ASSERT_MSG_NE(m1, m2, "Both members got the same handle");

        // Modify m2 to foo2(10.10.10.3) and read it back
        controller.ModifyActionProfileMember(0, profile, m2, "cIngress.foo2", OneValue(0x0a0a0a03));
        bm::ActionProfile::Member m;
        bool found =
            core->mt_act_prof_get_member(0, profile, m2, &m) == bm::MatchErrorCode::SUCCESS;
        NS_TEST_EXPECT_MSG_EQ(found && m.action_fn && m.action_fn->get_name() == "cIngress.foo2",
                              true,
                              "Action not modified");
        NS_TEST_EXPECT_MSG_EQ(found && m.action_data.size() == 1 &&
                                  m.action_data.get(0).get<uint32_t>() == 0x0a0a0a03u,
                              true,
                              "Action data not modified");

        // Put m1 into a new group and read the group back
        bm::ActionProfile::grp_hdl_t grp = 0;
        controller.CreateActionProfileGroup(0, profile, &grp);
        controller.AddMemberToGroup(0, profile, m1, grp);
        bm::ActionProfile::Group g;
        found = core->mt_act_prof_get_group(0, profile, grp, &g) == bm::MatchErrorCode::SUCCESS;
        NS_TEST_EXPECT_MSG_EQ(found && g.mbr_handles.size() == 1 && g.mbr_handles[0] == m1,
                              true,
                              "The group should hold exactly m1");

        controller.DeleteActionProfileMember(0, profile, m2);
        NS_TEST_EXPECT_MSG_EQ(controller.GetActionProfileMembers(0, profile).size(),
                              1u,
                              "Member not deleted");
    }
};

/**
 * \ingroup p4sim-tests
 * Flow entries on a switch of another architecture: an entry is added, read
 * back, modified and deleted. The controller programs of PSA and PNA have the
 * table of the v1model one, which the pipeline core runs.
 */
class P4ControllerArchFlowEntryTestCase : public P4TestCase
{
  public:
    /**
     * \param archName the name of the architecture, for the test name
     * \param arch the P4SwitchArch of the switch
     * \param program the BMv2 JSON in p4src/controller
     * \param control the control that holds the table
     */
    P4ControllerArchFlowEntryTestCase(const std::string& archName,
                                      uint32_t arch,
                                      const std::string& program,
                                      const std::string& control)
        : P4TestCase("Flow entries on " + archName + ": add, modify, delete"),
          m_arch(arch),
          m_program(program),
          m_control(control)
    {
    }

  private:
    void DoRun() override
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        Ptr<P4SwitchNetDevice> sw =
            CreateSwitch(CreateDataDirFilename("p4src/controller/" + m_program), "", m_arch);
        P4Controller controller;
        controller.RegisterSwitch(sw);
        if (sw->GetCore() == nullptr)
        {
            NS_TEST_ASSERT_MSG_NE(sw->GetCore(), nullptr, "The switch has no core");
            return;
        }
        P4RuntimeApi api(*sw->GetCore());
        const std::string table = m_control + ".mac_port";
        NS_TEST_ASSERT_MSG_EQ(controller.GetTableEntryCount(0, table), 0, "Table not empty");

        // Add 00:00:00:00:00:02 -> to_port(2) and read it back
        std::vector<bm::MatchKeyParam> key = {
            bm::MatchKeyParam(bm::MatchKeyParam::Type::EXACT, std::string("\0\0\0\0\0\x02", 6))};
        bm::entry_handle_t handle = 0;
        controller.AddFlowEntry(0, table, key, m_control + ".to_port", OneValue(2), handle);
        NS_TEST_ASSERT_MSG_EQ(controller.GetTableEntryCount(0, table), 1, "Entry not added");
        bm::MatchTable::Entry e;
        NS_TEST_ASSERT_MSG_EQ(api.GetEntry(table, handle, &e), 0, "Entry not found");
        NS_TEST_EXPECT_MSG_EQ(e.action_fn && e.action_fn->get_name() == m_control + ".to_port",
                              true,
                              "Wrong action");
        NS_TEST_EXPECT_MSG_EQ(
            (e.action_data.size() == 1 && e.action_data.get(0).get<uint32_t>() == 2),
            true,
            "Wrong port");

        // Modify it to drop, then delete it
        controller.ModifyFlowEntry(0, table, handle, m_control + ".drop", bm::ActionData());
        NS_TEST_ASSERT_MSG_EQ(api.GetEntry(table, handle, &e), 0, "Entry lost");
        NS_TEST_EXPECT_MSG_EQ(e.action_fn && e.action_fn->get_name() == m_control + ".drop",
                              true,
                              "Action not modified");
        controller.DeleteFlowEntry(0, table, handle);
        NS_TEST_EXPECT_MSG_EQ(controller.GetTableEntryCount(0, table), 0, "Entry not deleted");
    }

    uint32_t m_arch;       ///< P4SwitchArch of the switch
    std::string m_program; ///< BMv2 JSON in p4src/controller
    std::string m_control; ///< the control that holds the table
};

/**
 * \ingroup p4sim-tests
 * Meter arrays: the rates of one meter are set, read and reset, and the other
 * meters of the array keep no rates. P4Controller and P4RuntimeApi read the same
 * rates; a failed read gives none. The index is an int, which the old overloads
 * (SetMeterRates() with a size_t) did not accept.
 */
class P4ControllerMeterTestCase : public P4TestCase
{
  public:
    P4ControllerMeterTestCase()
        : P4TestCase("Meter array: set, read, reset the rates of one meter")
    {
    }

  private:
    /// Whether \p read holds the two rates of \p expected
    static bool SameRates(const std::vector<bm::Meter::rate_config_t>& read,
                          const std::vector<bm::Meter::rate_config_t>& expected)
    {
        return read.size() == 2 && read[0].info_rate == expected[0].info_rate &&
               read[0].burst_size == expected[0].burst_size &&
               read[1].info_rate == expected[1].info_rate &&
               read[1].burst_size == expected[1].burst_size;
    }

    void DoRun() override
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        Ptr<P4SwitchNetDevice> sw =
            CreateSwitch(CreateDataDirFilename("p4src/controller/controller_v1model.json"), "");
        P4Controller controller;
        controller.RegisterSwitch(sw);
        P4RuntimeApi api(*sw->GetCore());
        const std::string meter = "MyIngress.port_meter"; // 4 meters, packets

        // Committed and peak rate (packets per microsecond) and burst sizes of meter 2
        const std::vector<bm::Meter::rate_config_t> rates = {
            bm::Meter::rate_config_t::make(0.001, 10),
            bm::Meter::rate_config_t::make(0.002, 20)};
        controller.MeterSetRates(0, meter, 2, rates);
        std::vector<bm::Meter::rate_config_t> read;
        NS_TEST_ASSERT_MSG_EQ(api.MeterGetRates(meter, 2, &read), 0, "Cannot read meter 2");
        NS_TEST_EXPECT_MSG_EQ(SameRates(read, rates), true, "Meter 2 has other rates");
        controller.MeterGetRates(0, meter, 2, &read);
        NS_TEST_EXPECT_MSG_EQ(SameRates(read, rates),
                              true,
                              "P4Controller reads other rates of meter 2");
        NS_TEST_ASSERT_MSG_EQ(api.MeterGetRates(meter, 1, &read), 0, "Cannot read meter 1");
        NS_TEST_EXPECT_MSG_EQ(read.size(), 0u, "Meter 1 got rates too");

        // Failed reads: no such meter, an index past the end, no such switch
        read = rates;
        controller.MeterGetRates(0, "MyIngress.none", 2, &read);
        NS_TEST_EXPECT_MSG_EQ(read.size(), 0u, "Rates of a meter that does not exist");
        read = rates;
        controller.MeterGetRates(0, meter, 4, &read);
        NS_TEST_EXPECT_MSG_EQ(read.size(), 0u, "Rates of a meter past the end");
        read = rates;
        controller.MeterGetRates(1, meter, 2, &read);
        NS_TEST_EXPECT_MSG_EQ(read.size(), 0u, "Rates of a switch that does not exist");

        controller.MeterResetRates(0, meter, 2);
        NS_TEST_ASSERT_MSG_EQ(api.MeterGetRates(meter, 2, &read), 0, "Cannot read meter 2");
        NS_TEST_EXPECT_MSG_EQ(read.size(), 0u, "Meter 2 not reset");
        read = rates;
        controller.MeterGetRates(0, meter, 2, &read);
        NS_TEST_EXPECT_MSG_EQ(read.size(), 0u, "P4Controller reads rates of a reset meter");
    }
};

/**
 * \ingroup p4sim-tests
 * A call of P4RuntimeApi with a null output argument fails (-1) and leaves the
 * switch as it was, also through P4Controller.
 */
class P4RuntimeApiNullOutputTestCase : public P4TestCase
{
  public:
    P4RuntimeApiNullOutputTestCase()
        : P4TestCase("P4RuntimeApi: a null output argument gives -1")
    {
    }

  private:
    void DoRun() override
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        Ptr<P4SwitchNetDevice> sw =
            CreateSwitch(CreateDataDirFilename("p4src/controller/controller_v1model.json"), "");
        Ptr<P4SwitchNetDevice> profileSw =
            CreateSwitch(CreateDataDirFilename("p4src/action_profile_v1model/action-profile.json"),
                         "");
        P4RuntimeApi api(*sw->GetCore());
        P4RuntimeApi profileApi(*profileSw->GetCore());
        const std::string table = "MyIngress.mac_port";
        std::vector<bm::MatchKeyParam> key = {
            bm::MatchKeyParam(bm::MatchKeyParam::Type::EXACT, std::string("\0\0\0\0\0\x02", 6))};

        NS_TEST_EXPECT_MSG_EQ(
            api.AddFlowEntry(table, key, "MyIngress.to_port", OneValue(1), nullptr),
            -1,
            "AddFlowEntry");
        NS_TEST_EXPECT_MSG_EQ(api.GetNumEntries(table), 0, "AddFlowEntry added an entry");
        NS_TEST_EXPECT_MSG_EQ(api.GetEntry(table, 0, nullptr), -1, "GetEntry");
        NS_TEST_EXPECT_MSG_EQ(api.GetDefaultEntry(table, nullptr), -1, "GetDefaultEntry");
        NS_TEST_EXPECT_MSG_EQ(api.GetEntryFromKey(table, key, nullptr), -1, "GetEntryFromKey");
        NS_TEST_EXPECT_MSG_EQ(api.MeterGetRates("MyIngress.port_meter", 0, nullptr),
                              -1,
                              "MeterGetRates");
        NS_TEST_EXPECT_MSG_EQ(api.RegisterRead("MyIngress.none", 0, nullptr), -1, "RegisterRead");
        NS_TEST_EXPECT_MSG_EQ(api.Serialize(nullptr), -1, "Serialize");
        NS_TEST_EXPECT_MSG_EQ(api.GetConfig(nullptr), -1, "GetConfig");

        const std::string profile = "action_profile_1";
        NS_TEST_EXPECT_MSG_EQ(
            profileApi.AddActionProfileMember(profile, "cIngress.foo1", OneValue(1), nullptr),
            -1,
            "AddActionProfileMember");
        NS_TEST_EXPECT_MSG_EQ(profileApi.CreateActionProfileGroup(profile, nullptr),
                              -1,
                              "CreateActionProfileGroup");
        NS_TEST_EXPECT_MSG_EQ(profileApi.GetActionProfileMembers(profile, nullptr),
                              -1,
                              "GetActionProfileMembers");
        std::vector<bm::ActionProfile::Member> members;
        profileApi.GetActionProfileMembers(profile, &members);
        NS_TEST_EXPECT_MSG_EQ(members.size(), 0u, "AddActionProfileMember added a member");

        // P4Controller passes the caller's stream on
        P4Controller controller;
        controller.RegisterSwitch(sw);
        controller.Serialize(0, nullptr);
    }
};

/**
 * \ingroup p4sim-tests
 * Mirroring sessions: added to a port and to a multicast group, read, and
 * deleted, like mirroring_add, mirroring_add_mc, mirroring_get and
 * mirroring_delete of simple_switch_CLI.
 */
class P4ControllerMirroringTestCase : public P4TestCase
{
  public:
    /**
     * \param archName the name of the architecture, for the test name
     * \param arch the P4SwitchArch of the switch
     * \param program the BMv2 JSON in p4src/clone
     */
    P4ControllerMirroringTestCase(const std::string& archName,
                                  uint32_t arch,
                                  const std::string& program)
        : P4TestCase("Mirroring sessions on " + archName + ": add, get, delete"),
          m_arch(arch),
          m_program(program)
    {
    }

  private:
    void DoRun() override
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        Ptr<P4SwitchNetDevice> sw =
            CreateSwitch(CreateDataDirFilename("p4src/clone/" + m_program), "", m_arch);
        P4Controller controller;
        controller.RegisterSwitch(sw);
        P4SwitchCore* core = sw->GetCore();
        if (core == nullptr)
        {
            NS_TEST_ASSERT_MSG_NE(core, nullptr, "The switch has no core");
            return;
        }

        // Session 5 to port 2, read back from the core
        NS_TEST_ASSERT_MSG_EQ(controller.MirroringAdd(0, 5, 2), true, "Session 5 not added");
        P4SwitchCore::MirroringSessionConfig config{};
        NS_TEST_ASSERT_MSG_EQ(core->GetMirroringSession(5, &config), true, "No session 5");
        NS_TEST_EXPECT_MSG_EQ(config.egress_port_valid && config.egress_port == 2,
                              true,
                              "Session 5 should send its clones to port 2");
        NS_TEST_EXPECT_MSG_EQ(config.mgid_valid, false, "Session 5 has no multicast group");

        // Session 6 to multicast group 3, read back with MirroringGet()
        NS_TEST_ASSERT_MSG_EQ(controller.MirroringAddMc(0, 6, 3), true, "Session 6 not added");
        config = {};
        NS_TEST_ASSERT_MSG_EQ(controller.MirroringGet(0, 6, &config), true, "No session 6");
        NS_TEST_EXPECT_MSG_EQ(config.mgid_valid && config.mgid == 3,
                              true,
                              "Session 6 should send its clones to multicast group 3");
        NS_TEST_EXPECT_MSG_EQ(config.egress_port_valid, false, "Session 6 has no port");

        // Session IDs are 0 to 32767, as in simple_switch
        NS_TEST_EXPECT_MSG_EQ(controller.MirroringAdd(0, 32768, 1), false, "Session ID too big");
        NS_TEST_EXPECT_MSG_EQ(controller.MirroringGet(0, 32768), false, "Session 32768 added");
        NS_TEST_EXPECT_MSG_EQ(controller.MirroringAdd(1, 5, 2), false, "There is no switch 1");

        // Delete session 5: session 6 stays
        NS_TEST_EXPECT_MSG_EQ(controller.MirroringDelete(0, 5), true, "Session 5 not deleted");
        NS_TEST_EXPECT_MSG_EQ(core->GetMirroringSession(5, &config), false, "Session 5 left");
        NS_TEST_EXPECT_MSG_EQ(controller.MirroringGet(0, 5), false, "Session 5 left");
        NS_TEST_EXPECT_MSG_EQ(controller.MirroringDelete(0, 5), false, "Session 5 deleted twice");
        NS_TEST_EXPECT_MSG_EQ(controller.MirroringGet(0, 6), true, "Session 6 deleted too");
    }

    uint32_t m_arch;       ///< P4SwitchArch of the switch
    std::string m_program; ///< BMv2 JSON in p4src/clone
};

/**
 * \ingroup p4sim-tests
 * The commands that simple_switch_CLI adds to the runtime CLI, which use the
 * "simple_switch" Thrift service. The flow table file adds mirroring session 5
 * (port 2), 6 (multicast group 1) and 7, deletes 7 again, gives egress port 1
 * room for one frame and lets port 2 send 100 frames per second. Two frames that
 * the P4 program clones to session 5 show that the clones use the session and
 * that the queues follow these settings. Then simple_switch_CLI reads the
 * sessions and the time of the switch.
 *
 * An idle port sends a frame at once, and a frame waits in the
 * queue only while the port is busy. So the switch's ports send at 1 Gbps, and
 * a first frame, L0, keeps port 1 busy: the first original then waits in the
 * queue, which is full, and the second one is dropped.
 */
class P4SimpleSwitchCliTestCase : public P4TestCase
{
  public:
    P4SimpleSwitchCliTestCase()
        : P4TestCase("simple_switch_CLI: mirroring sessions, queue depth and rate, time")
    {
    }

  private:
    /// Host 0 sends a frame with this EtherType into port 0 (see clone_v1model.p4)
    void Send(uint16_t etherType)
    {
        m_hosts[0]->Send(Create<Packet>(4), Mac48Address("00:00:00:00:00:01"), etherType);
    }

    /// A host received a frame from the switch: note its EtherType and the time
    bool Receive(Ptr<NetDevice> host,
                 Ptr<const Packet> packet,
                 uint16_t protocol,
                 const Address& from,
                 const Address& to,
                 NetDevice::PacketType type)
    {
        auto port = std::find(m_hosts.begin(), m_hosts.end(), host) - m_hosts.begin();
        m_received[port].emplace_back(protocol, Simulator::Now());
        return true;
    }

    void DoRun() override
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        Ptr<Node> switchNode = CreateObject<Node>();
        Ptr<Node> hostNode = CreateObject<Node>();
        Ptr<P4SwitchNetDevice> sw = CreateObject<P4SwitchNetDevice>();
        sw->SetAttribute("JsonPath",
                         StringValue(CreateDataDirFilename("p4src/clone/clone_v1model.json")));
        sw->SetAttribute("FlowTablePath",
                         StringValue(CreateDataDirFilename("p4src/clone/flowtable_cli.txt")));
        sw->SetAttribute("FlowTableLoader", StringValue("Cli")); // and starts the Thrift server
        sw->SetAttribute("BmLogLevel", StringValue("off"));
        switchNode->AddDevice(sw);
        for (uint32_t i = 0; i < 3; i++)
        {
            Ptr<SimpleChannel> channel = CreateObject<SimpleChannel>();
            Ptr<SimpleNetDevice> port = CreateObject<SimpleNetDevice>();
            Ptr<SimpleNetDevice> host = CreateObject<SimpleNetDevice>();
            port->SetAddress(Mac48Address::Allocate());
            port->SetAttribute("DataRate", DataRateValue(DataRate("1Gbps")));
            host->SetAddress(Mac48Address::Allocate());
            port->SetChannel(channel);
            host->SetChannel(channel);
            switchNode->AddDevice(port);
            hostNode->AddDevice(host);
            sw->AddBridgePort(port);
            host->SetPromiscReceiveCallback(
                MakeCallback(&P4SimpleSwitchCliTestCase::Receive, this));
            m_hosts.push_back(host);
        }
        sw->Initialize(); // runs simple_switch_CLI with the flow table file

        P4CoreV1model* core = sw->GetV1ModelCore();
        P4SwitchCore::MirroringSessionConfig config{};
        NS_TEST_ASSERT_MSG_EQ(core->GetMirroringSession(5, &config),
                              true,
                              "mirroring_add did not add session 5");
        NS_TEST_EXPECT_MSG_EQ(config.egress_port_valid && config.egress_port == 2 &&
                                  !config.mgid_valid,
                              true,
                              "Session 5 should send its clones to port 2");
        config = {};
        NS_TEST_ASSERT_MSG_EQ(core->GetMirroringSession(6, &config),
                              true,
                              "mirroring_add_mc did not add session 6");
        NS_TEST_EXPECT_MSG_EQ(config.mgid_valid && config.mgid == 1 && !config.egress_port_valid,
                              true,
                              "Session 6 should send its clones to multicast group 1");
        NS_TEST_EXPECT_MSG_EQ(core->GetMirroringSession(7, &config),
                              false,
                              "mirroring_delete did not delete session 7");

        // L0 (not cloned) keeps port 1 busy. Then two frames that are cloned to
        // session 5: the originals go to port 1, the clones to port 2
        Simulator::Schedule(MilliSeconds(1), &P4SimpleSwitchCliTestCase::Send, this, 0x9000);
        Simulator::Schedule(MilliSeconds(1), &P4SimpleSwitchCliTestCase::Send, this, 0x9001);
        Simulator::Schedule(MilliSeconds(1), &P4SimpleSwitchCliTestCase::Send, this, 0x9004);
        Simulator::Stop(Seconds(1));
        Simulator::Run();

        // set_queue_depth 1 1: while port 1 sends L0, its queue holds one frame, so
        // the second original is dropped
        NS_TEST_EXPECT_MSG_EQ(m_received[1].size(),
                              2u,
                              "Port 1 should send L0 and only one original");
        if (m_received[1].size() == 2)
        {
            NS_TEST_EXPECT_MSG_EQ(m_received[1][1].first, 0x9001, "Wrong original on port 1");
        }
        // set_queue_rate 100 2: port 2 sends one frame per 10 ms
        NS_TEST_EXPECT_MSG_EQ(m_received[2].size(), 2u, "Port 2 should send both clones");
        if (m_received[2].size() == 2)
        {
            NS_TEST_EXPECT_MSG_EQ(m_received[2][0].first, 0x9001, "Wrong first clone");
            NS_TEST_EXPECT_MSG_GT_OR_EQ(m_received[2][1].second - m_received[2][0].second,
                                        MilliSeconds(10),
                                        "Port 2 should send the clones 10 ms apart");
        }

        // The clock of the switch is the simulation clock: 1 s since the start
        std::string out = RunCli("simple_switch_CLI",
                                 sw->GetThriftPort(),
                                 {"mirroring_get 5",
                                  "mirroring_get 6",
                                  "mirroring_get 7",
                                  "get_time_elapsed",
                                  "get_time_since_epoch"});
        const std::vector<std::string> expected = {
            "RuntimeCmd: MirroringSessionConfig(port=2, mgid=None)\n",
            "RuntimeCmd: MirroringSessionConfig(port=None, mgid=1)\n",
            "RuntimeCmd: Invalid mirroring operation (SESSION_NOT_FOUND)\n",
            "RuntimeCmd: 1000000\nRuntimeCmd: 1000000\n", // the two times
        };
        for (const std::string& line : expected)
        {
            NS_TEST_EXPECT_MSG_NE(out.find(line),
                                  std::string::npos,
                                  "simple_switch_CLI should print '" << line << "':\n"
                                                                      << out);
        }
    }

    std::vector<Ptr<SimpleNetDevice>> m_hosts;           ///< one per switch port
    std::vector<std::pair<uint16_t, Time>> m_received[3]; ///< (EtherType, time) per port
};

/**
 * \ingroup p4sim-tests
 * The commands that psa_switch_CLI adds to the runtime CLI, which use the
 * "psa_switch" Thrift service, on a PSA switch. The flow table file adds
 * mirroring sessions 5 (port 2) and 6 (multicast group 1), gives every egress
 * queue room for one frame and port 2 room for eight, lets every port send 100
 * frames per second and port 2 send 50, and in its last line sends frames for
 * unknown addresses to port 0. Frames check the queues and the last line. Then
 * psa_switch_CLI reads the sessions and the time of the switch, and a Thrift
 * client deletes a session.
 *
 * As in P4SimpleSwitchCliTestCase, a first frame, L0, keeps port 1 busy, so that
 * the frames after it wait in the queue.
 */
class P4PsaSwitchCliTestCase : public P4TestCase
{
  public:
    P4PsaSwitchCliTestCase()
        : P4TestCase("psa_switch_CLI: mirroring sessions, queue depth and rate, time")
    {
    }

  private:
    /// Host 0 sends a frame with this EtherType to \p dst (see egress_ports_psa.p4)
    void Send(const char* dst, uint16_t etherType)
    {
        m_hosts[0]->Send(Create<Packet>(4), Mac48Address(dst), etherType);
    }

    /// A host received a frame from the switch: note its EtherType and the time
    bool Receive(Ptr<NetDevice> host,
                 Ptr<const Packet> packet,
                 uint16_t protocol,
                 const Address& from,
                 const Address& to,
                 NetDevice::PacketType type)
    {
        auto port = std::find(m_hosts.begin(), m_hosts.end(), host) - m_hosts.begin();
        m_received[port].emplace_back(protocol, Simulator::Now());
        return true;
    }

    void DoRun() override
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        Ptr<Node> switchNode = CreateObject<Node>();
        Ptr<Node> hostNode = CreateObject<Node>();
        Ptr<P4SwitchNetDevice> sw = CreateObject<P4SwitchNetDevice>();
        sw->SetAttribute("P4SwitchArch", UintegerValue(P4SWITCH_ARCH_PSA));
        sw->SetAttribute(
            "JsonPath",
            StringValue(CreateDataDirFilename("p4src/egress_ports/egress_ports_psa.json")));
        sw->SetAttribute(
            "FlowTablePath",
            StringValue(CreateDataDirFilename("p4src/egress_ports/flowtable_psa_cli.txt")));
        sw->SetAttribute("FlowTableLoader", StringValue("Cli")); // and starts the Thrift server
        sw->SetAttribute("BmLogLevel", StringValue("off"));
        switchNode->AddDevice(sw);
        for (uint32_t i = 0; i < 3; i++)
        {
            Ptr<SimpleChannel> channel = CreateObject<SimpleChannel>();
            Ptr<SimpleNetDevice> port = CreateObject<SimpleNetDevice>();
            Ptr<SimpleNetDevice> host = CreateObject<SimpleNetDevice>();
            port->SetAddress(Mac48Address::Allocate());
            port->SetAttribute("DataRate", DataRateValue(DataRate("1Gbps")));
            host->SetAddress(Mac48Address::Allocate());
            port->SetChannel(channel);
            host->SetChannel(channel);
            switchNode->AddDevice(port);
            hostNode->AddDevice(host);
            sw->AddBridgePort(port);
            host->SetPromiscReceiveCallback(MakeCallback(&P4PsaSwitchCliTestCase::Receive, this));
            m_hosts.push_back(host);
        }
        sw->Initialize(); // runs psa_switch_CLI with the flow table file

        // Three frames for port 1, the first of them L0; three for port 2; one for
        // an unknown address
        Simulator::Schedule(MilliSeconds(1), [this]() {
            for (uint16_t etherType : {0x9000, 0x9001, 0x9002})
            {
                Send("00:00:00:00:00:01", etherType);
            }
            for (uint16_t etherType : {0x9003, 0x9004, 0x9005})
            {
                Send("00:00:00:00:00:02", etherType);
            }
            Send("00:00:00:00:00:03", 0x9006);
        });
        Simulator::Stop(Seconds(1));
        Simulator::Run();

        // set_queue_depth 1 and set_queue_rate 100: port 1 sends L0, and 10 ms
        // later the frame that waited in its queue. The third frame is dropped
        NS_TEST_EXPECT_MSG_EQ(m_received[1].size(), 2u, "Port 1 should send L0 and one frame");
        if (m_received[1].size() == 2)
        {
            NS_TEST_EXPECT_MSG_EQ(m_received[1][1].first, 0x9001, "Wrong second frame on port 1");
            NS_TEST_EXPECT_MSG_GT_OR_EQ(m_received[1][1].second - m_received[1][0].second,
                                        MilliSeconds(10),
                                        "Port 1 should send its frames 10 ms apart");
        }
        // set_queue_depth 8 2 and set_queue_rate 50 2: port 2 sends all three
        // frames, 20 ms apart
        NS_TEST_EXPECT_MSG_EQ(m_received[2].size(), 3u, "Port 2 should send all three frames");
        for (size_t i = 1; i < m_received[2].size(); i++)
        {
            NS_TEST_EXPECT_MSG_GT_OR_EQ(m_received[2][i].second - m_received[2][i - 1].second,
                                        MilliSeconds(20),
                                        "Port 2 should send its frames 20 ms apart");
        }
        // table_set_default, the last line of the file
        NS_TEST_EXPECT_MSG_EQ(m_received[0].size(),
                              1u,
                              "The frame for an unknown address should leave on port 0");

        // Session 7 is added with the API of the device, so mirroring_get reads
        // the sessions of the P4 core. The clock of the switch is the simulation
        // clock: 1 s since the start
        NS_TEST_ASSERT_MSG_EQ(sw->AddMirroringSession(7, 1), true, "Cannot add session 7");
        std::string out = RunCli("psa_switch_CLI",
                                 sw->GetThriftPort(),
                                 {"mirroring_get 5",
                                  "mirroring_get 6",
                                  "mirroring_get 7",
                                  "get_time_elapsed",
                                  "get_time_since_epoch"});
        const std::vector<std::string> expected = {
            "RuntimeCmd: MirroringSessionConfig(port=2, mgid=None)\n",
            "RuntimeCmd: MirroringSessionConfig(port=None, mgid=1)\n",
            "RuntimeCmd: MirroringSessionConfig(port=1, mgid=None)\n",
            "RuntimeCmd: 1000000\nRuntimeCmd: 1000000\n", // the two times
        };
        for (const std::string& line : expected)
        {
            NS_TEST_EXPECT_MSG_NE(out.find(line),
                                  std::string::npos,
                                  "psa_switch_CLI should print '" << line << "':\n"
                                                                  << out);
        }

        // Once session 6 is deleted, getting or deleting it fails with
        // SESSION_NOT_FOUND (1)
        out = DeletePsaMirroringSession(sw->GetThriftPort(), 6);
        NS_TEST_EXPECT_MSG_EQ(out,
                              "mirroring_session_delete ok\n"
                              "mirroring_session_get error 1\n"
                              "mirroring_session_delete error 1\n",
                              "Wrong replies of the psa_switch service");
    }

    std::vector<Ptr<SimpleNetDevice>> m_hosts;            ///< one per switch port
    std::vector<std::pair<uint16_t, Time>> m_received[3]; ///< (EtherType, time) per port
};

/**
 * \ingroup p4sim-tests
 * StartThriftServer: a runtime CLI of your own reads the flow table that the
 * switch loaded in the process. Without the attribute, the in-process load
 * starts no Thrift server; with FlowTableLoader Cli as well, the attribute
 * finds the server of the CLI running and starts no second one (which could
 * not bind the port and would end the process).
 */
class P4StartThriftServerTestCase : public P4TestCase
{
  public:
    P4StartThriftServerTestCase()
        : P4TestCase("StartThriftServer: simple_switch_CLI reads a flow table loaded in the "
                     "process")
    {
    }

  private:
    void DoRun() override
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        const std::string json = CreateDataDirFilename("p4src/flow_table/flow_table_v1model.json");
        const std::string flowTable = CreateTempDirFilename("flowtable_two.txt");
        std::ofstream(flowTable) << "table_add t_lpm forward 10.0.0.0/8 => 1\n"
                                    "table_add t_lpm forward 10.1.0.0/16 => 2\n";
        auto create = [&](const std::string& loader, bool start) {
            Ptr<Node> node = CreateObject<Node>();
            Ptr<P4SwitchNetDevice> sw = CreateObject<P4SwitchNetDevice>();
            sw->SetAttribute("JsonPath", StringValue(json));
            sw->SetAttribute("FlowTablePath", StringValue(flowTable));
            sw->SetAttribute("FlowTableLoader", StringValue(loader));
            sw->SetAttribute("StartThriftServer", BooleanValue(start));
            node->AddDevice(sw);
            sw->Initialize();
            return sw;
        };
        Ptr<P4SwitchNetDevice> plain = create("Auto", false);
        Ptr<P4SwitchNetDevice> started = create("Auto", true);
        Ptr<P4SwitchNetDevice> cli = create("Cli", true);

        NS_TEST_EXPECT_MSG_EQ(plain->GetCore()->IsThriftServerStarted(),
                              false,
                              "The in-process load started the Thrift server");
        for (const auto& sw : {started, cli})
        {
            NS_TEST_ASSERT_MSG_EQ(sw->GetCore()->IsThriftServerStarted(),
                                  true,
                                  "StartThriftServer did not start the server");
            std::string out =
                RunCli("simple_switch_CLI", sw->GetThriftPort(), {"table_num_entries t_lpm"});
            NS_TEST_EXPECT_MSG_NE(out.find("RuntimeCmd: 2\n"),
                                  std::string::npos,
                                  "simple_switch_CLI should count 2 entries:\n"
                                      << out);
        }
    }
};

/**
 * \ingroup p4sim-tests
 * The Thrift server of a switch runs until the process ends: BMv2 cannot stop
 * it. A runtime CLI that connects after the switch was destroyed must get an
 * error and not reach the freed switch (before the fix, the test runner died
 * with SIGSEGV). Before, the CLI reads the clock of the switch, and a Thrift call
 * of the "standard" service succeeds; after, the CLI cannot get the P4 program
 * of the switch, and the call fails with "... destroyed".
 */
class P4DestroyedSwitchThriftTestCase : public P4TestCase
{
  public:
    /**
     * \param archName "v1model" or "psa"
     * \param arch P4SwitchArch
     * \param cli the runtime CLI of the architecture
     * \param service the Thrift service of the architecture
     * \param json the P4 program, relative to the test directory
     */
    P4DestroyedSwitchThriftTestCase(const std::string& archName,
                                    uint32_t arch,
                                    const std::string& cli,
                                    const std::string& service,
                                    const std::string& json)
        : P4TestCase(cli + ": the Thrift port of a destroyed " + archName +
                     " switch answers with an error"),
          m_arch(arch),
          m_cli(cli),
          m_service(service),
          m_json(json)
    {
    }

  private:
    void DoRun() override
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        // No flow table: StartThriftServer starts the server
        Ptr<Node> node = CreateObject<Node>();
        Ptr<P4SwitchNetDevice> sw = CreateObject<P4SwitchNetDevice>();
        sw->SetAttribute("P4SwitchArch", UintegerValue(m_arch));
        sw->SetAttribute("JsonPath", StringValue(CreateDataDirFilename(m_json)));
        sw->SetAttribute("StartThriftServer", BooleanValue(true));
        sw->SetAttribute("BmLogLevel", StringValue("off"));
        node->AddDevice(sw);
        sw->Initialize();
        const int port = sw->GetThriftPort();

        std::string out = RunCli(m_cli, port, {"get_time_elapsed"});
        NS_TEST_EXPECT_MSG_NE(out.find("RuntimeCmd: 0\n"),
                              std::string::npos,
                              m_cli << " should read the clock of the switch:\n"
                                    << out);
        for (const std::string& service : {std::string("standard"), m_service})
        {
            NS_TEST_EXPECT_MSG_EQ(CallThrift(m_cli, port, service),
                                  "ok\n",
                                  "The " << service << " service should answer");
        }

        sw->Dispose(); // deletes the P4 core; its Thrift server keeps running
        NS_TEST_ASSERT_MSG_EQ((sw->GetCore() == nullptr), true, "The switch was not destroyed");

        out = RunCli(m_cli, port, {"get_time_elapsed"});
        NS_TEST_EXPECT_MSG_NE(out.find("Error when requesting JSON config from switch"),
                              std::string::npos,
                              m_cli << " should fail on the destroyed switch:\n"
                                    << out);
        for (const std::string& service : {std::string("standard"), m_service})
        {
            NS_TEST_EXPECT_MSG_EQ(CallThrift(m_cli, port, service),
                                  "error the P4sim switch of this Thrift port was destroyed\n",
                                  "The " << service << " service should refuse the call");
        }
    }

    uint32_t m_arch;       ///< P4SwitchArch
    std::string m_cli;     ///< the runtime CLI
    std::string m_service; ///< the Thrift service of the architecture
    std::string m_json;    ///< the P4 program
};

/**
 * \ingroup p4sim-tests
 * P4Controller tests.
 */
class P4ControllerTestSuite : public TestSuite
{
  public:
    P4ControllerTestSuite()
        : TestSuite("p4-controller", TestSuite::Type::UNIT)
    {
        AddTestCase(new P4ControllerFlowEntryTestCase, P4SIM_TEST_QUICK);
        AddTestCase(new P4ControllerActionProfileTestCase, P4SIM_TEST_QUICK);
        AddTestCase(new P4ControllerMeterTestCase, P4SIM_TEST_QUICK);
        AddTestCase(new P4RuntimeApiNullOutputTestCase, P4SIM_TEST_QUICK);
        AddTestCase(new P4ControllerArchFlowEntryTestCase("PSA",
                                                          P4SWITCH_ARCH_PSA,
                                                          "controller_psa.json",
                                                          "IngressImpl"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new P4ControllerArchFlowEntryTestCase("PNA",
                                                          P4NIC_ARCH_PNA,
                                                          "controller_pna.json",
                                                          "MainControlImpl"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new P4ControllerArchFlowEntryTestCase("the pipeline core",
                                                          P4SWITCH_ARCH_PIPELINE,
                                                          "controller_v1model.json",
                                                          "MyIngress"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new P4ControllerMirroringTestCase("v1model",
                                                      P4SWITCH_ARCH_V1MODEL,
                                                      "clone_v1model.json"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new P4ControllerMirroringTestCase("PSA", P4SWITCH_ARCH_PSA, "clone_psa.json"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new P4SimpleSwitchCliTestCase, P4SIM_TEST_QUICK);
        AddTestCase(new P4PsaSwitchCliTestCase, P4SIM_TEST_QUICK);
        AddTestCase(new P4StartThriftServerTestCase, P4SIM_TEST_QUICK);
        AddTestCase(new P4DestroyedSwitchThriftTestCase("v1model",
                                                        0,
                                                        "simple_switch_CLI",
                                                        "simple_switch",
                                                        "p4src/simple_v1model/simple_v1model.json"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new P4DestroyedSwitchThriftTestCase("PSA",
                                                        1,
                                                        "psa_switch_CLI",
                                                        "psa_switch",
                                                        "p4src/simple_psa/simple_psa.json"),
                    P4SIM_TEST_QUICK);
    }
};

static P4ControllerTestSuite g_p4ControllerTestSuite; //!< Static variable for test initialization
