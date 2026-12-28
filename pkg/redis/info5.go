package redis

import (
	"fmt"
	"strconv"
	"time"
)

// infoMemory models the allocator and Redis overhead separately, so the byte
// totals and ratios agree with each other as the client's keyspace grows.
func (i *Instance) infoMemory(c *client) []string {
	const startup = 812_000
	const rss = 10_051_584
	keyOverhead := 240 * len(c.keys)
	used := 866_000 + c.size + keyOverhead
	overhead := startup + keyOverhead
	peak := used + 41_216
	allocated := used + 16_384
	active := (allocated + 32_767) &^ 32_767
	resident := active + 2_097_152
	total := i.totalSystemMemory()
	const lua = 37_888
	itoa := strconv.Itoa
	kv := []string{
		"used_memory", itoa(used), "used_memory_human", redisHumanBytes(int64(used)),
		"used_memory_rss", itoa(rss), "used_memory_rss_human", redisHumanBytes(rss),
		"used_memory_peak", itoa(peak), "used_memory_peak_human", redisHumanBytes(int64(peak)),
		"used_memory_peak_perc", fmt.Sprintf("%.2f%%", 100*float64(used)/float64(peak)),
		"used_memory_overhead", itoa(overhead), "used_memory_startup", itoa(startup),
		"used_memory_dataset", itoa(used - overhead),
		"used_memory_dataset_perc", fmt.Sprintf("%.2f%%", 100*float64(used-overhead)/float64(used-startup)),
		"allocator_allocated", itoa(allocated), "allocator_active", itoa(active), "allocator_resident", itoa(resident),
		"total_system_memory", strconv.FormatInt(total, 10), "total_system_memory_human", redisHumanBytes(total),
		"used_memory_lua", itoa(lua), "used_memory_lua_human", redisHumanBytes(lua),
		"used_memory_scripts", "0", "used_memory_scripts_human", "0B", "number_of_cached_scripts", "0",
		"maxmemory", "0", "maxmemory_human", "0B", "maxmemory_policy", "noeviction",
		"allocator_frag_ratio", redisRatio(active, allocated), "allocator_frag_bytes", itoa(active - allocated),
		"allocator_rss_ratio", redisRatio(resident, active), "allocator_rss_bytes", itoa(resident - active),
		"rss_overhead_ratio", redisRatio(rss, resident), "rss_overhead_bytes", itoa(rss - resident),
		"mem_fragmentation_ratio", redisRatio(rss, used), "mem_fragmentation_bytes", itoa(rss - used),
		"mem_not_counted_for_evict", "0", "mem_replication_backlog", "0", "mem_clients_slaves", "0",
		"mem_clients_normal", "17016", "mem_aof_buffer", "0", "mem_allocator", i.memAllocator(),
		"active_defrag_running", "0", "lazyfree_pending_objects", "0",
	}
	if i.atLeast(6, 2) {
		kv = append(kv, "lazyfreed_objects", "0")
	}
	return kv
}

func redisHumanBytes(n int64) string {
	switch {
	case n < 1<<10:
		return strconv.FormatInt(n, 10) + "B"
	case n < 1<<20:
		return fmt.Sprintf("%.2fK", float64(n)/(1<<10))
	case n < 1<<30:
		return fmt.Sprintf("%.2fM", float64(n)/(1<<20))
	default:
		return fmt.Sprintf("%.2fG", float64(n)/(1<<30))
	}
}

func redisRatio(numerator, denominator int) string {
	return strconv.FormatFloat(float64(numerator)/float64(denominator), 'f', 2, 64)
}

func (i *Instance) infoPersistence(c *client) []string {
	kv := []string{
		"loading", "0", "rdb_changes_since_last_save", strconv.Itoa(c.changes),
		"rdb_bgsave_in_progress", "0", "rdb_last_save_time", strconv.FormatInt(c.saved.Unix(), 10),
		"rdb_last_bgsave_status", "ok", "rdb_last_bgsave_time_sec", "-1",
		"rdb_current_bgsave_time_sec", "-1", "rdb_last_cow_size", "0",
		"aof_enabled", "0", "aof_rewrite_in_progress", "0", "aof_rewrite_scheduled", "0",
		"aof_last_rewrite_time_sec", "-1", "aof_current_rewrite_time_sec", "-1",
		"aof_last_bgrewrite_status", "ok", "aof_last_write_status", "ok", "aof_last_cow_size", "0",
	}
	if i.atLeast(6, 0) {
		kv = append(kv, "module_fork_in_progress", "0", "module_fork_last_cow_size", "0")
	}
	return kv
}

func (i *Instance) infoStats(up time.Duration) []string {
	commands := 40_000 + int(up.Minutes())*7
	kv := []string{
		"total_connections_received", strconv.Itoa(1_000 + int(up.Hours())*3),
		"total_commands_processed", strconv.Itoa(commands), "instantaneous_ops_per_sec", "0",
		"total_net_input_bytes", strconv.FormatInt(int64(commands)*38, 10),
		"total_net_output_bytes", strconv.FormatInt(int64(commands)*79, 10),
		"instantaneous_input_kbps", "0.00", "instantaneous_output_kbps", "0.00",
		"rejected_connections", "0", "sync_full", "0", "sync_partial_ok", "0", "sync_partial_err", "0",
		"expired_keys", "0", "expired_stale_perc", "0.00", "expired_time_cap_reached_count", "0",
		"evicted_keys", "0", "keyspace_hits", strconv.Itoa(9_000 + int(up.Minutes())), "keyspace_misses", "312",
		"pubsub_channels", "0", "pubsub_patterns", "0", "latest_fork_usec", "0", "migrate_cached_sockets", "0",
		"slave_expires_tracked_keys", "0", "active_defrag_hits", "0", "active_defrag_misses", "0",
		"active_defrag_key_hits", "0", "active_defrag_key_misses", "0",
	}
	if i.atLeast(6, 0) {
		kv = append(kv,
			"tracking_total_keys", "0", "tracking_total_items", "0", "tracking_total_prefixes", "0",
			"unexpected_error_replies", "0",
			"total_reads_processed", strconv.Itoa(commands+1_000+int(up.Hours())*3),
			"total_writes_processed", strconv.Itoa(commands),
			"io_threaded_reads_processed", "0", "io_threaded_writes_processed", "0",
		)
	}
	return kv
}
