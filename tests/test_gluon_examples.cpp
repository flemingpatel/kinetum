// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/**
 * @file test_gluon_examples.cpp
 * @brief Plan shipped deployment examples through the production Gluon entry.
 * @author Fleming Patel
 *
 * Read the actual pipeline, inventory, and binding files shipped in the SDK
 * and private validation kit. Verify original-domain worker handoffs and reject
 * removal of each required transition without manufacturing missing bindings.
 */

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <filesystem>
#include <set>
#include <string>
#include <string_view>
#include <utility>

#include "gen/kinetum/control/v1/control.pb.h"
#include "src/axiom/axiom_pbtxt_io.hpp"
#include "src/common/file_io.hpp"
#include "src/common/canonical_content_identity.hpp"
#include "src/common/pbtxt.hpp"
#include "src/gluon/gluon_planner.hpp"
#include "src/provider/compiled_provider_topology.hpp"
#include "src/provider/deployment_plan_identity.hpp"
#include "src/provider/provider_contract_catalog.hpp"
#include "tests/gluon_test_deployment.hpp"

#ifndef KINETUM_TEST_SOURCE_ROOT
#error "KINETUM_TEST_SOURCE_ROOT must identify the repository source root"
#endif

namespace kinetum::gluon
{
namespace
{

/** @brief Source inputs and independent topology/storage expectations for one shipped deployment. */
struct example_spec {
	const char *directory;	    ///< Example directory and pipeline filename stem.
	const char *bindings;	    ///< Exact deployment-binding filename.
	const char *hardware;	    ///< Hardware inventory relative to the examples root.
	int32_t regions;	    ///< Region count used by the deployment.
	int expected_handoffs;	    ///< Exact number of cross-worker stage edges.
	uint32_t rx_descriptors;    ///< Authored descriptor population for each RX stream.
	uint32_t tx_descriptors;    ///< Authored descriptor population for each TX stream.
	uint64_t required_buffers;  ///< Independently derived complete per-domain ownership bound.
};

/** @brief Shared hardware inventory for the shipped d430 PCI examples. */
constexpr char D430_HARDWARE[] = "fan_in_edge_gateway/hardware_inventory_cloudlab_d430.pbtxt";

/** @brief Single-queue deployments selected by the validation profiles. */
constexpr std::array<example_spec, 4> SINGLE_QUEUE_EXAMPLES{{
	{"passthrough", "passthrough_tap_bindings.pbtxt", "passthrough/hardware_inventory_tap.pbtxt", 1, 0, 1024u,
	 1024u, 4480u},
	{"passthrough", "passthrough_pci_bindings.pbtxt", D430_HARDWARE, 1, 0, 2048u, 2048u, 6528u},
	{"fan_in_edge_gateway", "fan_in_edge_gateway_tap_bindings.pbtxt",
	 "fan_in_edge_gateway/hardware_inventory_tap.pbtxt", 3, 2, 1024u, 1024u, 13312u},
	{"fan_in_edge_gateway", "fan_in_edge_gateway_cloudlab_d430_bindings.pbtxt", D430_HARDWARE, 3, 2, 2048u, 2048u,
	 16384u},
}};

/** @brief Six-lane placement with one original storage domain. */
constexpr example_spec RSS_EXAMPLE{"fan_in_edge_gateway",
				   "fan_in_edge_gateway_cloudlab_d430_rx_rss_6_bindings.pbtxt",
				   D430_HARDWARE,
				   1,
				   60,
				   2048u,
				   2048u,
				   81856u};

/** @brief Parsed inputs retained while planning or removing an authored handoff. */
struct example_inputs {
	kinetum::axiom::v1::Pipeline pipeline;	      ///< Exact shipped logical graph.
	kinetum::hw::v1::HardwareInventory hardware;  ///< Explicit planning hardware facts.
	planner_options options;		      ///< Exact bindings and requested regions.
};

/**
 * @brief Load one deployment through the production protobuf-text readers.
 * @param spec Exact source filenames and deployment region count.
 * @return Parsed inputs, or the original loading error.
 */
kinetum::common::status_or<example_inputs> load_example(const example_spec &spec)
{
	const auto examples = std::filesystem::path(KINETUM_TEST_SOURCE_ROOT) / "examples";
	const auto directory = examples / spec.directory;
	auto pipeline_or = kinetum::axiom::load_pipeline_pbtxt(
		(directory / (std::string(spec.directory) + ".axiom.pbtxt")).string(), {});
	if (!pipeline_or.is_ok()) {
		return pipeline_or.error();
	}
	example_inputs inputs;
	inputs.pipeline = std::move(pipeline_or).value();
	const auto hardware_status = kinetum::common::read_pbtxt_file(
		(examples / spec.hardware).string(), kinetum::common::DEFAULT_MAX_FILE_SIZE, &inputs.hardware);
	if (!hardware_status.is_ok()) {
		return hardware_status;
	}
	inputs.options.regions = spec.regions;
	const auto bindings_status = kinetum::common::read_pbtxt_file((directory / spec.bindings).string(),
								      kinetum::common::DEFAULT_MAX_FILE_SIZE,
								      &inputs.options.deployment_bindings);
	if (!bindings_status.is_ok()) {
		return bindings_status;
	}
	return inputs;
}

/**
 * @brief Match each shared-pool transition to its exact cross-worker boundary.
 * @param planned Plan accepted by Gluon and the shared provider compiler.
 * @param expected_handoffs Independently expected number of worker handoffs.
 */
void expect_shared_pool_handoffs(const kinetum::gluon::v1::DeploymentPlan &planned, int expected_handoffs)
{
	ASSERT_EQ(planned.boundaries_size(), expected_handoffs);
	ASSERT_EQ(planned.storage_transitions_size(), expected_handoffs);
	ASSERT_EQ(planned.packet_storage_domains_size(), 1);
	std::set<std::pair<std::string, std::string>> endpoints;
	for (const auto &transition : planned.storage_transitions()) {
		EXPECT_EQ(transition.configuration().type_url(), kinetum::provider::ZERO_COPY_SHARE_TYPE_URL);
		EXPECT_EQ(transition.from_storage_domain_id(), "storage_dpdk_0");
		EXPECT_EQ(transition.to_storage_domain_id(), "storage_dpdk_0");
		EXPECT_EQ(transition.staging_capacity(), 0u);
		EXPECT_FALSE(transition.has_staging_numa_node());
		EXPECT_TRUE(transition.facility_instance_ids().empty());
		ASSERT_TRUE(transition.from_endpoint().has_stage_instance_id());
		ASSERT_TRUE(transition.to_endpoint().has_stage_instance_id());
		const auto &from = transition.from_endpoint().stage_instance_id();
		const auto &to = transition.to_endpoint().stage_instance_id();
		EXPECT_TRUE(endpoints.emplace(from, to).second);
	}
	for (const auto &boundary : planned.boundaries()) {
		EXPECT_EQ(endpoints.erase({boundary.from_stage_instance_id(), boundary.to_stage_instance_id()}), 1u);
	}
	EXPECT_TRUE(endpoints.empty());
}

/**
 * @brief Remove each required handoff independently and prove planning rejects it.
 * @param inputs Complete deployment inputs already proved valid by the caller.
 */
void expect_missing_handoffs_reject(const example_inputs &inputs)
{
	const auto &bindings = inputs.options.deployment_bindings;
	for (int index = 0; index < bindings.storage_transition_bindings_size(); ++index) {
		SCOPED_TRACE(bindings.storage_transition_bindings(index).transition_id());
		auto incomplete = inputs.options;
		incomplete.deployment_bindings.mutable_storage_transition_bindings()->DeleteSubrange(index, 1);
		const auto rejected = plan(inputs.pipeline, inputs.hardware, incomplete);
		ASSERT_FALSE(rejected.is_ok());
		EXPECT_EQ(rejected.error().code(), kinetum::common::status_code::INVALID_ARGUMENT);
		EXPECT_NE(rejected.error().message().find("missing same-domain execution-owner transition"),
			  std::string::npos);
	}
}

/**
 * @brief Validate every retained authored snapshot against the exact newly planned graph.
 * @param planned Complete generated plan, already admitted by the shared compiler.
 * @param spec Source example whose current snapshots must retain exact module membership.
 */
void expect_snapshots_match(const kinetum::gluon::v1::DeploymentPlan &planned, const example_spec &spec)
{
	constexpr std::array<const char *, 3> SNAPSHOTS{
		"config_snapshot.pbtxt",
		"config_snapshot_v2.pbtxt",
		"config_snapshot_guardrails_degradation.pbtxt",
	};
	const std::size_t count = std::string_view(spec.directory) == "passthrough" ? 1u : SNAPSHOTS.size();
	for (std::size_t index = 0u; index < count; ++index) {
		SCOPED_TRACE(SNAPSHOTS[index]);
		const auto path = std::filesystem::path(KINETUM_TEST_SOURCE_ROOT) / "examples" / spec.directory /
				  SNAPSHOTS[index];
		kinetum::control::v1::ConfigSnapshot snapshot;
		const auto read = kinetum::common::read_pbtxt_file(path.string(),
								   kinetum::common::DEFAULT_MAX_FILE_SIZE, &snapshot);
		ASSERT_TRUE(read.is_ok()) << read.message();
		const auto canonical = kinetum::common::canonicalize_config_snapshot(snapshot, planned);
		ASSERT_TRUE(canonical.is_ok()) << canonical.error().message();
	}
}

/**
 * @brief Prove the actual RSS examples carry an ordinary, exact-width, nondefault i40e key.
 * @param planned Complete plan emitted by the production readers and planner.
 * @param compiled Compact topology already admitted by the production compiler.
 */
void expect_i40e_rss_profile(const kinetum::gluon::v1::DeploymentPlan &planned,
			     const kinetum::provider::compiled_provider_topology &compiled)
{
	constexpr std::array<uint32_t, 13> PMD_DEFAULT_KEY{
		0x6b793944, 0x23504cb5, 0x5bea75b6, 0x309f4f12, 0x3dc0a2b8, 0x024ddcdf, 0x339b8ca0,
		0x4c4af64a, 0x34fac605, 0x55d85839, 0x3a58997d, 0x2ec938e1, 0x66031581,
	};
	const std::string_view native_default(reinterpret_cast<const char *>(PMD_DEFAULT_KEY.data()),
					      sizeof(PMD_DEFAULT_KEY));
	ASSERT_EQ(planned.traffic_steering_profiles_size(), 2);
	for (const auto &profile : planned.traffic_steering_profiles()) {
		EXPECT_EQ(profile.kind(), kinetum::gluon::v1::TRAFFIC_STEERING_KIND_RSS);
		EXPECT_FALSE(profile.symmetric());
		EXPECT_EQ(profile.hash_key().size(), 52u);
		EXPECT_NE(std::string_view(profile.hash_key()), native_default);
		EXPECT_EQ(profile.hash_key(), planned.traffic_steering_profiles(0).hash_key());
		ASSERT_EQ(profile.hash_fields_size(), 3);
		EXPECT_EQ(profile.hash_fields(0), "ipv4");
		EXPECT_EQ(profile.hash_fields(1), "udp");
		EXPECT_EQ(profile.hash_fields(2), "tcp");
	}
	ASSERT_EQ(planned.receive_affinities_size(), 1);
	EXPECT_EQ(planned.receive_affinities(0).reference_port(), "wan0");
	ASSERT_EQ(compiled.receive_affinities.size(), 1u);
	EXPECT_EQ(compiled.receive_affinities[0].inputs.size(), 2u);
	for (const auto &boundary : planned.boundaries()) {
		EXPECT_EQ(boundary.data_ring_capacity(), 256u);
		EXPECT_EQ(boundary.future_output_hold_capacity(), 256u);
	}
	for (const auto &worker : compiled.transition_topology.workers) {
		ASSERT_EQ(worker.cut_groups.size(), 1u);
		EXPECT_TRUE(worker.cut_groups.front().inputs.empty());
		EXPECT_EQ(worker.cut_groups.front().outputs.size(), 10u);
		EXPECT_EQ(worker.inbound_boundary_indices.size(), 10u);
	}
	const bool shared = compiled.storage_domains.size() == 1u;
	for (const auto &stream : compiled.io_streams) {
		const bool rx = stream.direction == kinetum::provider::compiled_io_stream_direction::RX;
		EXPECT_EQ(stream.admission_reserve, rx && shared ? 64u : 0u);
	}
	ASSERT_EQ(compiled.steering_profiles.size(), 2u);
	for (const auto &profile : compiled.steering_profiles) {
		EXPECT_FALSE(profile.symmetric);
		EXPECT_EQ(profile.hash_key, planned.traffic_steering_profiles(0).hash_key());
	}
}

/**
 * @brief Pin authored queue depths and independently derived storage floors for a shipped example.
 * @param planned Complete plan emitted from the shipped inputs.
 * @param compiled Topology admitted by the production compiler.
 * @param spec Expected RX/TX descriptor populations and per-domain buffer floor.
 */
void expect_storage_budget(const kinetum::gluon::v1::DeploymentPlan &planned,
			   const kinetum::provider::compiled_provider_topology &compiled, const example_spec &spec)
{
	ASSERT_EQ(compiled.storage_domains.size(), static_cast<std::size_t>(planned.packet_storage_domains_size()));
	for (const auto &stream : planned.io_streams()) {
		EXPECT_EQ(stream.descriptor_count(), stream.direction() == kinetum::gluon::v1::IO_STREAM_DIRECTION_RX ?
							     spec.rx_descriptors :
							     spec.tx_descriptors);
	}
	for (const auto &domain : compiled.storage_domains) {
		SCOPED_TRACE(domain.storage_domain_id);
		EXPECT_EQ(domain.budget.required_min_buffers, spec.required_buffers);
	}
}

}  // namespace

/** @brief Shipped single-queue examples preserve authored storage and complete worker handoffs. */
TEST(gluon_examples, single_queue_bindings_plan_exact_handoffs)
{
	for (const auto &spec : SINGLE_QUEUE_EXAMPLES) {
		SCOPED_TRACE(spec.bindings);
		auto inputs_or = load_example(spec);
		ASSERT_TRUE(inputs_or.is_ok()) << inputs_or.error().message();
		const auto &inputs = inputs_or.value();
		const auto planned = plan(inputs.pipeline, inputs.hardware, inputs.options);
		ASSERT_TRUE(planned.is_ok()) << planned.error().message();
		const auto compiled = kinetum::provider::compile_provider_topology(planned.value());
		ASSERT_TRUE(compiled.is_ok()) << compiled.error().message();
		expect_storage_budget(planned.value(), compiled.value(), spec);
		expect_shared_pool_handoffs(planned.value(), spec.expected_handoffs);
		expect_snapshots_match(planned.value(), spec);
	}
}

/** @brief A missing handoff in an otherwise valid shipped deployment fails before publication. */
TEST(gluon_examples, missing_single_queue_handoff_rejects)
{
	for (const auto &spec : SINGLE_QUEUE_EXAMPLES) {
		SCOPED_TRACE(spec.bindings);
		auto inputs_or = load_example(spec);
		ASSERT_TRUE(inputs_or.is_ok()) << inputs_or.error().message();
		const auto &inputs = inputs_or.value();
		const auto baseline = plan(inputs.pipeline, inputs.hardware, inputs.options);
		ASSERT_TRUE(baseline.is_ok()) << baseline.error().message();
		expect_missing_handoffs_reject(inputs);
	}
}

/** @brief Every RSS ingress context can reach all six NAT owners on the exact eight-core inventory. */
TEST(gluon_examples, rss_bindings_plan_complete_context_selection_handoffs)
{
	auto inputs_or = load_example(RSS_EXAMPLE);
	ASSERT_TRUE(inputs_or.is_ok()) << inputs_or.error().message();
	const auto &inputs = inputs_or.value();
	const auto planned = plan(inputs.pipeline, inputs.hardware, inputs.options);
	ASSERT_TRUE(planned.is_ok()) << planned.error().message();
	EXPECT_EQ(planned.value().execution_lanes_size(), 6);
	EXPECT_EQ(planned.value().worker_placements_size(), 6);
	EXPECT_EQ(planned->pipeline().stages_size(), 9);
	EXPECT_EQ(planned->stage_instances_size(), 54);
	ASSERT_EQ(planned->module_context_domains_size(), 3);
	EXPECT_EQ(planned->module_context_domains(0).module_id(), "kinetum.acl");
	EXPECT_EQ(planned->module_context_domains(0).context_instance_ids_size(), 12);
	EXPECT_EQ(planned->module_context_domains(1).module_id(), "kinetum.nat44");
	EXPECT_EQ(planned->module_context_domains(1).context_instance_ids_size(), 6);
	const auto compiled = kinetum::provider::compile_provider_topology(planned.value());
	ASSERT_TRUE(compiled.is_ok()) << compiled.error().message();
	expect_i40e_rss_profile(planned.value(), compiled.value());
	ASSERT_EQ(compiled->storage_domains.size(), 1u);
	expect_storage_budget(planned.value(), compiled.value(), RSS_EXAMPLE);
	expect_shared_pool_handoffs(planned.value(), RSS_EXAMPLE.expected_handoffs);
	expect_snapshots_match(planned.value(), RSS_EXAMPLE);
	expect_missing_handoffs_reject(inputs);
	auto incomplete = planned.value();
	incomplete.mutable_boundaries()->RemoveLast();
	const auto rejected = kinetum::provider::compile_provider_topology(incomplete);
	ASSERT_FALSE(rejected.is_ok());
	EXPECT_NE(rejected.error().message().find("boundaries[] missing executable edge"), std::string::npos);
}

/** @brief Matching lane numbers in different regions still require remote ownership and no cyclic reserve. */
TEST(gluon_examples, a_split_placement_keeps_every_directed_fan_in_channel)
{
	auto inputs = load_example(RSS_EXAMPLE);
	ASSERT_TRUE(inputs.is_ok()) << inputs.error().message();
	inputs->options.regions = 3;
	auto &bindings = inputs->options.deployment_bindings;
	for (auto &stream : *bindings.mutable_io_stream_bindings()) {
		ASSERT_EQ(stream.queues_size(), 6);
		stream.mutable_queues()->DeleteSubrange(2, 4);
	}
	auto *resources = bindings.mutable_module_context_resource_bindings();
	for (int i = resources->size(); i-- > 0;) {
		const auto &lane = resources->Get(i).lane_id();
		if (lane != "lane_0" && lane != "lane_1") {
			resources->DeleteSubrange(i, 1);
		}
	}
	bindings.clear_boundary_data_capacity();
	bindings.clear_boundary_hold_capacity();
	bindings.clear_storage_transition_bindings();
	for (const std::string source : {"acl0", "acl1"}) {
		for (const std::string from : {"lane_0", "lane_1"}) {
			for (const std::string to : {"lane_0", "lane_1"}) {
				auto id = source;
				id.append("_").append(from).append("_").append(to);
				kinetum::test::add_zero_copy_stage_transition_binding(bindings, id, source, from, "nat",
										      to, "storage_dpdk_0");
			}
		}
	}
	const auto planned = plan(inputs->pipeline, inputs->hardware, inputs->options);
	ASSERT_TRUE(planned.is_ok()) << planned.error().message();
	ASSERT_EQ(planned->worker_placements_size(), 6);
	expect_shared_pool_handoffs(planned.value(), 8);
	const auto compiled = provider::compile_provider_topology(planned.value());
	ASSERT_TRUE(compiled.is_ok()) << compiled.error().message();
	ASSERT_EQ(compiled->receive_affinities.size(), 1u);
	for (const auto &input : compiled->receive_affinities.front().inputs) {
		ASSERT_EQ(input.locations.size(), 2u);
		for (const auto &location : input.locations) {
			EXPECT_FALSE(location.on_receiver);
		}
	}
	for (const auto &stream : compiled->io_streams) {
		EXPECT_EQ(stream.admission_reserve, 0u);
	}
	for (const auto &instance : compiled->stage_instances) {
		for (const auto limit : instance.admission_reserves) {
			EXPECT_EQ(limit, 0u);
		}
	}
}

/** @brief Steering, reference choice and queue bounds participate in the sealed deployment identity. */
TEST(gluon_examples, receive_inputs_and_boundary_limits_change_plan_identity)
{
	auto inputs = load_example(RSS_EXAMPLE);
	ASSERT_TRUE(inputs.is_ok()) << inputs.error().message();
	const auto initial = plan(inputs->pipeline, inputs->hardware, inputs->options);
	ASSERT_TRUE(initial.is_ok()) << initial.error().message();
	ASSERT_EQ(initial->receive_affinities_size(), 1);
	ASSERT_EQ(initial->traffic_steering_profiles_size(), 2);
	ASSERT_FALSE(initial->traffic_steering_profiles(0).hash_key().empty());
	const auto changed = [&](const auto &edit) {
		auto candidate = initial.value();
		edit(candidate);
		const auto digest = provider::compute_deployment_plan_content_hash(candidate);
		ASSERT_TRUE(digest.is_ok()) << digest.error().message();
		EXPECT_NE(digest.value(), initial->content_hash());
		EXPECT_FALSE(provider::verify_deployment_plan_content_hash(candidate).is_ok());
	};
	changed([](auto &p) { p.mutable_receive_affinities(0)->set_reference_port("wan1"); });
	changed([](auto &p) { p.mutable_boundaries(0)->set_data_ring_capacity(128u); });
	changed([](auto &p) { p.mutable_boundaries(0)->set_future_output_hold_capacity(128u); });
	changed([](auto &p) { (*p.mutable_traffic_steering_profiles(0)->mutable_hash_key())[0] ^= 1; });
	changed([](auto &p) { p.mutable_traffic_steering_profiles(0)->mutable_hash_fields()->RemoveLast(); });
}

/** @brief A second selector adds 30 outputs that each wait for ten upstream CUTs, even at minimal queue depth. */
TEST(gluon_examples, successive_selectors_compile_exact_revisit_dependencies)
{
	auto inputs_or = load_example(RSS_EXAMPLE);
	ASSERT_TRUE(inputs_or.is_ok()) << inputs_or.error().message();
	auto &inputs = inputs_or.value();
	for (auto &stage : *inputs.pipeline.mutable_stages()) {
		if (stage.stage_id() == "qos") {
			stage.mutable_module()->set_module_id("kinetum.test_second_selector");
			stage.mutable_module()->set_context_selection(
				kinetum::axiom::v1::MODULE_CONTEXT_SELECTION_MODULE);
		}
	}
	auto &bindings = inputs.options.deployment_bindings;
	bindings.set_boundary_data_capacity(8u);
	bindings.set_boundary_hold_capacity(8u);
	for (uint32_t source = 0u; source < 6u; ++source) {
		for (uint32_t target = 0u; target < 6u; ++target) {
			if (source == target) {
				continue;
			}
			const auto from = "lane_" + std::to_string(source);
			const auto to = "lane_" + std::to_string(target);
			std::string id{"share_"};
			id.append(from).append("_").append(to);
			kinetum::test::add_zero_copy_stage_transition_binding(bindings, id, "nat", from, "qos", to,
									      "storage_dpdk_0");
		}
	}
	const auto result = plan(inputs.pipeline, inputs.hardware, inputs.options);
	ASSERT_TRUE(result.is_ok()) << result.error().message();
	const auto compiled = kinetum::provider::compile_provider_topology(result.value());
	ASSERT_TRUE(compiled.is_ok()) << compiled.error().message();
	const auto &transition = compiled->transition_topology;
	ASSERT_EQ(transition.boundaries.size(), 90u);
	std::size_t dependencies = 0u;
	for (const auto &worker : transition.workers) {
		ASSERT_EQ(worker.cut_groups.size(), 2u);
		EXPECT_TRUE(worker.cut_groups.front().inputs.empty());
		EXPECT_EQ(worker.cut_groups.front().outputs.size(), 10u);
		const auto &later = worker.cut_groups.back();
		EXPECT_EQ(later.outputs.size(), 5u);
		EXPECT_EQ(later.inputs.size(), 10u);
		dependencies += later.outputs.size() * later.inputs.size();
		for (const auto input : later.inputs) {
			const auto &edge = transition.boundaries[worker.inbound_boundary_indices[input]];
			EXPECT_EQ(compiled->stage_instances[edge.to_stage_instance_index].logical_stage_id, "nat");
		}
	}
	EXPECT_EQ(dependencies, 300u);
	for (const auto &stream : compiled->io_streams) {
		if (stream.direction == kinetum::provider::compiled_io_stream_direction::RX) {
			EXPECT_EQ(stream.admission_reserve, 128u);
		}
	}
}

/** @brief Both shipped separate-storage fixtures compile through the strict readers and real planner. */
TEST(gluon_examples, per_queue_storage_bindings_plan_original_domains)
{
	/** @brief Independently expected pool and lane populations for one physical fixture. */
	struct storage_example {
		example_spec source;	///< Exact fixture paths and worker handoffs.
		int pool_count;		///< Independent number of RX allocation domains.
		int lane_count;		///< Independent execution-lane count.
		uint32_t pool_buffers;	///< Exact per-domain physical buffer population.
	};
	constexpr std::array<storage_example, 2> EXAMPLES{{
		{{"fan_in_edge_gateway", "fan_in_edge_gateway_cloudlab_d430_per_rx_queue_bindings.pbtxt", D430_HARDWARE,
		  3, 2, 2048u, 2048u, 9920u},
		 2,
		 1,
		 65535u},
		{{"fan_in_edge_gateway", "fan_in_edge_gateway_cloudlab_d430_rx_rss_6_per_rx_queue_bindings.pbtxt",
		  D430_HARDWARE, 1, 60, 2048u, 2048u, 26048u},
		 12,
		 6,
		 26048u},
	}};
	for (const auto &spec : EXAMPLES) {
		SCOPED_TRACE(spec.source.bindings);
		auto inputs_or = load_example(spec.source);
		ASSERT_TRUE(inputs_or.is_ok()) << inputs_or.error().message();
		const auto &inputs = inputs_or.value();
		const auto planned = plan(inputs.pipeline, inputs.hardware, inputs.options);
		ASSERT_TRUE(planned.is_ok()) << planned.error().message();
		ASSERT_EQ(planned->packet_storage_domains_size(), spec.pool_count);
		EXPECT_EQ(planned->execution_lanes_size(), spec.lane_count);
		EXPECT_EQ(planned->worker_placements_size(), spec.source.regions * spec.lane_count);
		EXPECT_EQ(planned->boundaries_size(), spec.source.expected_handoffs);
		ASSERT_EQ(planned->storage_transitions_size(), spec.source.expected_handoffs);
		expect_snapshots_match(planned.value(), spec.source);
		const auto compiled = kinetum::provider::compile_provider_topology(planned.value());
		ASSERT_TRUE(compiled.is_ok()) << compiled.error().message();
		if (spec.lane_count == 6) {
			expect_i40e_rss_profile(planned.value(), compiled.value());
		}
		expect_storage_budget(planned.value(), compiled.value(), spec.source);
		for (const auto &domain : planned->packet_storage_domains()) {
			EXPECT_EQ(domain.buffer_count(), spec.pool_buffers);
		}
		std::set<std::string> rx_domains;
		for (const auto &stream : planned->io_streams()) {
			if (stream.direction() == kinetum::gluon::v1::IO_STREAM_DIRECTION_RX) {
				ASSERT_TRUE(stream.has_rx_storage_domain_id());
				EXPECT_TRUE(rx_domains.insert(stream.rx_storage_domain_id()).second);
			}
		}
		EXPECT_EQ(rx_domains.size(), static_cast<std::size_t>(spec.pool_count));
		for (const auto &stream : planned->io_streams()) {
			if (stream.direction() != kinetum::gluon::v1::IO_STREAM_DIRECTION_TX) {
				continue;
			}
			const std::set<std::string> admitted(stream.tx_storage().storage_domain_ids().begin(),
							     stream.tx_storage().storage_domain_ids().end());
			EXPECT_EQ(admitted, rx_domains);
			EXPECT_EQ(admitted.size(), static_cast<std::size_t>(spec.pool_count));
		}
		for (const auto &transition : planned->storage_transitions()) {
			EXPECT_EQ(transition.configuration().type_url(), kinetum::provider::ZERO_COPY_SHARE_TYPE_URL);
			EXPECT_EQ(transition.from_storage_domain_id(), transition.to_storage_domain_id());
			EXPECT_TRUE(rx_domains.contains(transition.from_storage_domain_id()));
			EXPECT_EQ(transition.staging_capacity(), 0u);
		}
		expect_missing_handoffs_reject(inputs);
	}
}

}  // namespace kinetum::gluon
