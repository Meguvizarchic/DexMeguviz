// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

#include "native_apk_scan.hpp"
#include "miniz.h"
#include "source/sha256.hpp"
#if defined(DMG_INFLATE_LIBDEFLATE)
#include "libdeflate.h"
#endif
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <fstream>
#include <limits>
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>
#include <cstdlib>
#include <cstddef>

// Opt-in stage instrumentation for the Android fast path. Everything inside
// DMG_STAGE_TIMING is compiled out of production builds, which keeps the
// default path free of timers, extra CRC passes and logging.
#if defined(DMG_STAGE_TIMING)
#include <chrono>
#include <cstdio>
#if defined(__ANDROID__)
#include <android/log.h>
#endif
#endif

namespace native_apk_candidate {
namespace {
#if defined(DMG_STAGE_TIMING)
using StageClock=std::chrono::steady_clock;
struct StageTiming {uint64_t open_ns=0,resize_ns=0,inflate_ns=0,crc_ns=0,scan_ns=0,wire_ns=0,publish_ns=0,digest_ns=0;};
uint64_t stage_ns(StageClock::time_point start){
 return uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(StageClock::now()-start).count());
}
// Slots are opaque UTF-16 values; replace non-ASCII units rather than re-encoding.
std::string stage_slot(const std::u16string& slot){
 std::string out;out.reserve(slot.size());
 for(char16_t c:slot)out.push_back(c<0x80?static_cast<char>(c):'?');
 return out;
}
void stage_log(const std::string& line){
#if defined(__ANDROID__)
 __android_log_print(ANDROID_LOG_INFO,"DexMeguStage","%s",line.c_str());
#else
 std::fprintf(stderr,"I/DexMeguStage: %s\n",line.c_str());
#endif
}
constexpr double kNsToMs=1.0/1e6;
#endif
[[noreturn]] void fail(const char* s){throw std::runtime_error(s);}
void add(uint64_t& v,uint64_t n,uint64_t cap){if(n>cap || v>cap-n)fail("source-set byte limit");v+=n;}
struct alignas(std::max_align_t) AllocHeader { size_t bytes; };
struct Alloc { uint64_t used=0,limit=0; };
void* alloc(void* opaque,size_t n,size_t size){
 auto& a=*static_cast<Alloc*>(opaque);if(size && n>SIZE_MAX/size)return nullptr;size_t bytes=n*size;
 if(bytes>SIZE_MAX-sizeof(AllocHeader) || bytes>a.limit || a.used>a.limit-bytes)return nullptr;
 auto* h=static_cast<AllocHeader*>(std::malloc(sizeof(AllocHeader)+bytes));if(!h)return nullptr;
 h->bytes=bytes;a.used+=bytes;void* p=h+1;std::memset(p,0,bytes);return p;
}
void release(void* opaque,void* ptr){if(!ptr)return;auto* h=static_cast<AllocHeader*>(ptr)-1;auto& a=*static_cast<Alloc*>(opaque);a.used-=h->bytes;std::free(h);}
void* reallocate(void* opaque,void* ptr,size_t n,size_t size){
 if(!ptr)return alloc(opaque,n,size);if(size&&n>SIZE_MAX/size)return nullptr;auto bytes=n*size;
 auto& a=*static_cast<Alloc*>(opaque);auto* h=static_cast<AllocHeader*>(ptr)-1;const auto prior=h->bytes;
 if(bytes>SIZE_MAX-sizeof(AllocHeader)||bytes>a.limit||a.used-prior>a.limit-bytes)return nullptr;
 auto* next=static_cast<AllocHeader*>(std::realloc(h,sizeof(AllocHeader)+bytes));if(!next)return nullptr;
 next->bytes=bytes;a.used=a.used-prior+bytes;return next+1;
}
struct Reader {
 std::ifstream file;Alloc memory;mz_zip_archive zip{};bool open=false;
 static size_t read(void* ctx,mz_uint64 offset,void* data,size_t count){
  auto& f=static_cast<Reader*>(ctx)->file;if(offset>uint64_t(std::numeric_limits<std::streamoff>::max())||count>size_t(std::numeric_limits<std::streamsize>::max()))return 0;
  f.clear();f.seekg(static_cast<std::streamoff>(offset));if(!f)return 0;f.read(static_cast<char*>(data),static_cast<std::streamsize>(count));return static_cast<size_t>(f.gcount());
 }
 Reader(const std::filesystem::path& p,uint64_t size,uint64_t cap):file(p,std::ios::binary),memory{0,cap}{
  if(!file)fail("open archive");zip.m_pRead=read;zip.m_pIO_opaque=this;zip.m_pAlloc=alloc;zip.m_pRealloc=reallocate;zip.m_pFree=release;zip.m_pAlloc_opaque=&memory;
  if(!mz_zip_reader_init(&zip,size,0))fail("unsupported, corrupt or over-budget ZIP directory");open=true;
 }
 ~Reader(){if(open)mz_zip_reader_end(&zip);}
 Reader(const Reader&)=delete;Reader& operator=(const Reader&)=delete;
};
struct Identity {std::filesystem::path canonical;uint64_t size;std::filesystem::file_time_type modified;};
Identity identity(const std::filesystem::path& p){
 if(!std::filesystem::is_regular_file(p))fail("archive is not a regular file");return {std::filesystem::canonical(p),std::filesystem::file_size(p),std::filesystem::last_write_time(p)};
}
bool same(const Identity&a,const Identity&b){return a.canonical==b.canonical&&a.size==b.size&&a.modified==b.modified;}
uint32_t ordinal(const std::string& name){
 if(name=="classes.dex")return 1;if(name.size()<12||name.compare(0,7,"classes")||name.compare(name.size()-4,4,".dex"))return 0;
 auto n=name.substr(7,name.size()-11);if(n.empty())return 0;for(char c:n)if(c<'0'||c>'9')return 0;
 if(n[0]=='0')fail("noncanonical DEX ordinal");uint64_t v=0;for(char c:n){v=v*10+unsigned(c-'0');if(v>INT32_MAX)fail("DEX ordinal overflow");}
 if(v<2)fail("noncanonical DEX ordinal");return uint32_t(v);
}
struct Task {Source source;};
struct Gate {
 std::mutex m;std::condition_variable cv;uint64_t active=0,cap;bool stopped=false;
 explicit Gate(uint64_t c):cap(c){}
 // A source larger than the whole budget can never satisfy the predicate below;
 // reject it explicitly instead of waiting forever. scan() already rejects such
 // an entry in the central-directory loop, so this guard only protects direct
 // callers that bypass it.
 bool acquire(uint64_t size){if(size>cap)fail("max_inflight is below one DEX entry");std::unique_lock<std::mutex> lock(m);cv.wait(lock,[&]{return stopped || size<=cap-active;});if(stopped)return false;active+=size;return true;}
 void drop(uint64_t size){std::lock_guard<std::mutex> lock(m);active-=size;cv.notify_all();}
 void stop(){std::lock_guard<std::mutex> lock(m);stopped=true;cv.notify_all();}
};
struct Lease {Gate& g;uint64_t n;~Lease(){g.drop(n);}};
#if defined(DMG_INFLATE_LIBDEFLATE)
// LIBDEFLATE introduces a single owned decoder per worker; the deleter keeps the
// allocation exception-safe without changing the public types.
struct DecompressorDeleter { void operator()(libdeflate_decompressor* d) const {if(d)libdeflate_free_decompressor(d);} };
using Decompressor=std::unique_ptr<libdeflate_decompressor,DecompressorDeleter>;
enum class Inflate : uint8_t {
 kOk,      // decoded and the ZIP CRC matched
 kCrcBad,  // decoded, but the bytes do not match the entry CRC
 kUnusable // structurally unsupported here; caller falls back to miniz
};
// Upper bound for the worker-local compressed scratch. libdeflate needs one
// contiguous stream, so an entry whose compressed size exceeds this cap takes
// the streaming miniz path instead of being buffered. The cap derives from the
// entry's uncompressed size, which the caller already bounds with
// max_one_dex_bytes and accounts in the inflight Gate: a legal DEFLATE stream is
// at most a few tenths of a percent larger than its output (stored-block
// overhead), so 12.5% plus 64 KiB admits every ordinary encoding while keeping
// the scratch within the same order as the output buffer beside it. Without the
// cap a crafted archive can point many central-directory entries at one large
// local header and make every worker buffer up to the archive size, which no
// limit accounted for (the Gate only charges uncompressed bytes).
mz_uint64 scratch_cap(mz_uint64 uncompressed){
 const mz_uint64 extra=uncompressed/8+(mz_uint64(64)<<10);
 return uncompressed>UINT64_MAX-extra?UINT64_MAX:uncompressed+extra;
}
// libdeflate decodes a whole DEFLATE stream from one contiguous buffer, so the
// entry's compressed bytes are read into a worker-local buffer first. The local
// header is parsed exactly as miniz does: the central directory supplies the
// method and sizes, while the data offset comes from the local header's own
// filename/extra lengths, which a legal archive may pad.
Inflate inflate_deflate(Reader& r,const mz_zip_archive_file_stat& st,std::vector<uint8_t>& out,
                        std::vector<uint8_t>& compressed,libdeflate_decompressor* decoder){
 // Only DEFLATE reaches here; stored entries keep the untouched miniz path. The
 // exact uncompressed size is passed so libdeflate fails on both overlong and
 // short streams instead of silently producing a shorter buffer. The scratch
 // cap is checked before any allocation, so an oversized compressed size never
 // grows the buffer; it degrades to the streaming extraction below.
 if(st.m_method!=MZ_DEFLATED||!st.m_comp_size||st.m_uncomp_size!=out.size()||st.m_comp_size>SIZE_MAX||
    st.m_comp_size>scratch_cap(st.m_uncomp_size))return Inflate::kUnusable;
 uint8_t header[30];const mz_uint64 header_ofs=st.m_local_header_ofs;
 if(Reader::read(&r,header_ofs,header,sizeof(header))!=sizeof(header))return Inflate::kUnusable;
 if(header[0]!=0x50||header[1]!=0x4b||header[2]!=0x03||header[3]!=0x04)return Inflate::kUnusable;
 const mz_uint64 name_len=mz_uint64(header[26])|(mz_uint64(header[27])<<8);
 const mz_uint64 extra_len=mz_uint64(header[28])|(mz_uint64(header[29])<<8);
 const mz_uint64 data_ofs=header_ofs+sizeof(header)+name_len+extra_len;
 if(data_ofs>r.zip.m_archive_size||st.m_comp_size>r.zip.m_archive_size-data_ofs)return Inflate::kUnusable;
 const size_t comp_size=size_t(st.m_comp_size);
 compressed.resize(comp_size);
 if(Reader::read(&r,data_ofs,compressed.data(),comp_size)!=comp_size)return Inflate::kUnusable;
 if(libdeflate_deflate_decompress(decoder,compressed.data(),comp_size,out.data(),out.size(),nullptr)!=LIBDEFLATE_SUCCESS)return Inflate::kUnusable;
 // miniz folded this check into extraction; libdeflate does not compute CRCs, so
 // the existing hardware-accelerated mz_crc32 supplies the identical guarantee.
 return mz_uint32(mz_crc32(MZ_CRC32_INIT,out.data(),out.size()))==st.m_crc32?Inflate::kOk:Inflate::kCrcBad;
}
#endif
}
Response scan(const std::vector<Input>& inputs,const Limits& l,const dmg_fast_plans_v1* plans,const dmg_fast_limits_v1& scan_limits){
 // Validate even if every explicitly permitted input is resource-only.
 if(scan_limits.struct_size!=sizeof(scan_limits)||scan_limits.abi_version!=DMG_ABI_VERSION||
    scan_limits.caller_asserts_valid_sorted_dex!=1||scan_limits.reserved||!scan_limits.max_dex_bytes||
    !scan_limits.max_total_rows||scan_limits.max_total_rows>65536||scan_limits.max_total_calls>100000||
    !scan_limits.max_output_utf16_units||scan_limits.max_output_utf16_units>1048576||
    !scan_limits.max_code_units||scan_limits.max_code_units>1048576||
    !scan_limits.max_instructions||scan_limits.max_instructions>1048576)fail("invalid fast scan limits");
 if(!plans||inputs.empty()||inputs.size()>l.max_inputs||l.workers<1||l.workers>32||!l.max_sources_per_input||!l.max_entries_per_input||!l.max_archive_bytes_per_input||!l.max_archive_bytes||!l.max_dex_bytes_per_input||!l.max_one_dex_bytes||!l.max_inflight_dex_bytes||!l.max_zip_metadata_bytes_per_reader||!l.max_total_rows)fail("invalid input or limits");
 // max_one_dex_bytes is an upper bound a caller may set above the real largest
 // DEX, so it is not compared with max_inflight_dex_bytes here; a genuine
 // max_inflight < entry size fails per entry in the central-directory loop below
 // with an explicit error. max_dex_bytes_per_input and max_dex_bytes are
 // aggregate sums rather than per-entry caps, so a larger max_one_dex only makes
 // that cap non-binding.
 Response out;std::vector<Task> tasks;std::vector<Identity> ids;std::set<std::u16string> slots;
#if defined(DMG_STAGE_TIMING)
 // The central-directory pass runs on the calling thread before any worker
 // starts; it is timed as its own `directory_ms` slice of the call wall clock.
 const StageClock::time_point call_start=StageClock::now();
 const StageClock::time_point directory_start=call_start;
#endif
 for(uint32_t i=0;i<inputs.size();++i){
  auto& input=inputs[i];if(input.slot.empty()||input.slot.size()>4096||input.slot.find(u'\0')!=std::u16string::npos||!slots.insert(input.slot).second)fail("invalid or duplicate slot");
  auto id=identity(input.apk);if(!id.size||id.size>l.max_archive_bytes_per_input)fail("archive byte limit");add(out.archive_bytes,id.size,l.max_archive_bytes);ids.push_back(id);
  Reader r(input.apk,id.size,l.max_zip_metadata_bytes_per_reader);auto count=mz_zip_reader_get_num_files(&r.zip);if(count>l.max_entries_per_input)fail("ZIP entry limit");
  std::vector<Task> per;std::set<std::string> names;uint64_t total=0,compressed=0;
  for(uint32_t j=0;j<count;++j){
   auto needed=mz_zip_reader_get_filename(&r.zip,j,nullptr,0);if(!needed||needed>65536)fail("ZIP filename");std::vector<char> n(needed);
   if(mz_zip_reader_get_filename(&r.zip,j,n.data(),needed)!=needed||std::strlen(n.data())!=needed-1)fail("ZIP filename encoding");
   std::string name(n.data());auto ord=ordinal(name);if(!ord)continue;
   mz_zip_archive_file_stat st{};if(!names.insert(name).second||!mz_zip_reader_file_stat(&r.zip,j,&st)||st.m_is_directory||!mz_zip_reader_is_file_supported(&r.zip,j)||
    (st.m_method!=0&&st.m_method!=8)||st.m_uncomp_size==0||st.m_comp_size==0||(st.m_method==0&&st.m_comp_size!=st.m_uncomp_size)||st.m_uncomp_size>l.max_one_dex_bytes||st.m_uncomp_size>l.max_inflight_dex_bytes||st.m_comp_size>id.size||per.size()>=l.max_sources_per_input||tasks.size()+per.size()>=l.max_sources)fail("DEX entry or source limit");
   add(total,st.m_uncomp_size,l.max_dex_bytes_per_input);add(out.dex_bytes,st.m_uncomp_size,l.max_dex_bytes);
   add(compressed,st.m_comp_size,UINT64_MAX);add(out.compressed_bytes,st.m_comp_size,UINT64_MAX);
   per.push_back({{input.slot,i,j,ord,st.m_uncomp_size,st.m_comp_size,st.m_crc32}});
  }
  if(per.empty()&&!input.allow_no_dex)fail("no DEX entries");std::sort(per.begin(),per.end(),[](const Task&a,const Task&b){return a.source.ordinal<b.source.ordinal;});
  out.inputs.push_back({input.slot,static_cast<uint32_t>(per.size()),id.size,total,compressed});
  tasks.insert(tasks.end(),per.begin(),per.end());
 }
 std::vector<Item> staged(tasks.size());std::atomic<size_t> next{0};Gate gate(l.max_inflight_dex_bytes);std::mutex errors_mutex,rows_mutex;std::exception_ptr first;uint64_t rows=0;
#if defined(DMG_STAGE_TIMING)
 // Mutex-guarded sum of the worker stage counters; instrumentation only.
 const uint64_t directory_ns=stage_ns(directory_start);
 StageTiming totals;std::mutex totals_mutex;
#endif
 // LPT dispatch: largest uncompressed DEX first so the longest task starts at t=0
 // instead of possibly last. Results still land in staged[index], so the published
 // order and every per-input/ordinal field are unchanged; only start order moves.
 std::vector<size_t> order(tasks.size());for(size_t i=0;i<order.size();++i)order[i]=i;
 std::stable_sort(order.begin(),order.end(),[&](size_t a,size_t b){return tasks[a].source.size>tasks[b].source.size;});
 auto worker=[&]{
  try{
   std::unique_ptr<Reader> reader;uint32_t current=UINT32_MAX;
   // Worker-local extraction buffers: one allocation per worker instead of one
   // zero-initialised allocation per DEX. `resize` only grows, and miniz requires
   // the output buffer to hold the whole entry, so a reused larger buffer is safe.
   std::vector<uint8_t> bytes;std::vector<uint8_t> io(65536);
#if defined(DMG_INFLATE_LIBDEFLATE)
   // One decoder and one compressed-byte scratch buffer per worker. Both are
   // reused across DEX entries, but the buffer is NOT a fixed constant cost: it
   // grows to the largest admitted compressed size and stays there (resize never
   // shrinks), so the real bound is workers x scratch_cap(largest DEX) above.
   // Entries exceeding that cap skip this path entirely.
   Decompressor decoder(libdeflate_alloc_decompressor());
   if(!decoder)fail("libdeflate decompressor allocation");
   std::vector<uint8_t> compressed;
#endif
   for(;;){auto slot=next.fetch_add(1);if(slot>=order.size())break;const auto index=order[slot];auto& source=tasks[index].source;if(!gate.acquire(source.size))break;Lease lease{gate,source.size};
#if defined(DMG_STAGE_TIMING)
    StageTiming stage_timing;const StageClock::time_point dex_start=StageClock::now();
#endif
    if(current!=source.input_index){
#if defined(DMG_STAGE_TIMING)
     const auto open_start=StageClock::now();
#endif
     reader=std::make_unique<Reader>(inputs[source.input_index].apk,ids[source.input_index].size,l.max_zip_metadata_bytes_per_reader);current=source.input_index;
#if defined(DMG_STAGE_TIMING)
     stage_timing.open_ns=stage_ns(open_start);
#endif
    }
    if(source.size>SIZE_MAX)fail("DEX is too large");
#if defined(DMG_STAGE_TIMING)
    // `bytes.resize` on a reused buffer still touches every new page the first
    // time a worker grows; keeping it separate from extract shows whether the
    // unexplained time is buffer preparation rather than deflate work.
    const auto resize_start=StageClock::now();
    bytes.resize(size_t(source.size));
    stage_timing.resize_ns=stage_ns(resize_start);
#else
    bytes.resize(size_t(source.size));
#endif
#if defined(DMG_STAGE_TIMING)
    // miniz folds the CRC32 check into extraction, so the measured extract time
    // is inflate+CRC. A standalone mz_crc32 pass over the same buffer gives the
    // CRC slice; inflate alone is reported as extract minus that slice.
    auto inflate_start=StageClock::now();
#endif
#if defined(DMG_INFLATE_LIBDEFLATE)
    // DEFLATE entries go through libdeflate; stored entries keep the untouched
    // miniz extraction. A structurally unusable local header also falls back to
    // miniz, so this build can only reject an entry when miniz would reject it
    // too. A decoded entry whose CRC does not match fails immediately instead of
    // silently retrying another decoder.
    mz_zip_archive_file_stat stat{};
    if(!mz_zip_reader_file_stat(&reader->zip,source.central_index,&stat))fail("DEX entry metadata");
    const auto outcome=stat.m_method==MZ_DEFLATED?inflate_deflate(*reader,stat,bytes,compressed,decoder.get()):Inflate::kUnusable;
    if(outcome==Inflate::kCrcBad)fail("DEX extraction or CRC failure");
    if(outcome==Inflate::kUnusable){
     if(!mz_zip_reader_extract_to_mem_no_alloc(&reader->zip,source.central_index,bytes.data(),bytes.size(),0,io.data(),io.size()))fail("DEX extraction or CRC failure");
    }
#else
    if(!mz_zip_reader_extract_to_mem_no_alloc(&reader->zip,source.central_index,bytes.data(),bytes.size(),0,io.data(),io.size()))fail("DEX extraction or CRC failure");
#endif
#if defined(DMG_STAGE_TIMING)
    stage_timing.inflate_ns=stage_ns(inflate_start);
    const auto crc_start=StageClock::now();
    const auto stage_crc=mz_crc32(MZ_CRC32_INIT,bytes.data(),bytes.size());
    stage_timing.crc_ns=stage_ns(crc_start);
    if(uint32_t(stage_crc)!=source.crc)fail("DEX extraction or CRC failure");
    auto scan_start=StageClock::now();
#endif
    dmg_fast_results_v1* raw=nullptr;uint32_t failed=UINT32_MAX;dmg_error err{};auto status=dmg_fast_scan_v1(plans,bytes.data(),bytes.size(),&scan_limits,&raw,&failed,&err);
#if defined(DMG_STAGE_TIMING)
    stage_timing.scan_ns=stage_ns(scan_start);
    auto wire_start=StageClock::now();
#endif
    std::unique_ptr<dmg_fast_results_v1,ResultDeleter> result(raw);if(status!=DMG_OK||!result)throw FastFailure(status==DMG_OK?static_cast<dmg_status>(DMG_INTERNAL_ERROR):status,failed,err);
    uint32_t count=0;if(dmg_fast_results_count_v1(raw,&count)!=DMG_OK)fail("fast result count");uint64_t own_rows=0;
    for(uint32_t rule=0;rule<count;++rule){dmg_fast_rule_info_v1 info{};if(dmg_fast_rule_info_get_v1(raw,rule,&info)!=DMG_OK)fail("fast rule result");add(own_rows,info.candidates_count,l.max_total_rows);}
    {std::lock_guard<std::mutex> lock(rows_mutex);add(rows,own_rows,l.max_total_rows);}
#if defined(DMG_STAGE_TIMING)
    stage_timing.wire_ns=stage_ns(wire_start);
#endif
    std::string digest;if(l.digest_matched_sources&&own_rows)
#if defined(DMG_STAGE_TIMING)
    {const auto digest_start=StageClock::now();digest=dexmeguviz::sha256(std::span<const uint8_t>(bytes));stage_timing.digest_ns=stage_ns(digest_start);}
#else
     digest=dexmeguviz::sha256(std::span<const uint8_t>(bytes));
#endif
#if defined(DMG_STAGE_TIMING)
    const auto publish_start=StageClock::now();
#endif
    staged[index]={source,std::move(digest),std::move(result)};
#if defined(DMG_STAGE_TIMING)
    stage_timing.publish_ns=stage_ns(publish_start);
    {
     const uint64_t total_ns=stage_ns(dex_start);
     char line[420];
     std::snprintf(line,sizeof(line),
      "dex slot=%s ordinal=%u bytes=%llu open_ms=%.3f resize_ms=%.3f extract_ms=%.3f crc_ms=%.3f inflate_ms=%.3f scan_ms=%.3f wire_ms=%.3f publish_ms=%.3f digest_ms=%.3f total_ms=%.3f rows=%llu",
      stage_slot(source.slot).c_str(),source.ordinal,static_cast<unsigned long long>(source.size),
      stage_timing.open_ns*kNsToMs,stage_timing.resize_ns*kNsToMs,
      stage_timing.inflate_ns*kNsToMs,stage_timing.crc_ns*kNsToMs,
      (stage_timing.inflate_ns>stage_timing.crc_ns?stage_timing.inflate_ns-stage_timing.crc_ns:0)*kNsToMs,
      stage_timing.scan_ns*kNsToMs,stage_timing.wire_ns*kNsToMs,stage_timing.publish_ns*kNsToMs,
      stage_timing.digest_ns*kNsToMs,total_ns*kNsToMs,static_cast<unsigned long long>(own_rows));
     stage_log(line);
     std::lock_guard<std::mutex> lock(totals_mutex);
     totals.open_ns+=stage_timing.open_ns;totals.resize_ns+=stage_timing.resize_ns;
     totals.inflate_ns+=stage_timing.inflate_ns;totals.crc_ns+=stage_timing.crc_ns;
     totals.scan_ns+=stage_timing.scan_ns;totals.wire_ns+=stage_timing.wire_ns;
     totals.publish_ns+=stage_timing.publish_ns;totals.digest_ns+=stage_timing.digest_ns;
    }
#endif
   }
  }catch(...){std::lock_guard<std::mutex> lock(errors_mutex);if(!first)first=std::current_exception();gate.stop();}
 };
 std::vector<std::thread> workers;try{for(uint32_t i=0;i<std::min<size_t>(l.workers,tasks.size());++i)workers.emplace_back(worker);}catch(...){gate.stop();for(auto& t:workers)t.join();throw;}
 for(auto& t:workers)t.join();if(first)std::rethrow_exception(first);
#if defined(DMG_STAGE_TIMING)
 {
  const uint64_t wall_ns=stage_ns(call_start);
  const uint64_t sum_ns=totals.open_ns+totals.inflate_ns+totals.scan_ns+totals.wire_ns+totals.digest_ns;
  char line[512];
  std::snprintf(line,sizeof(line),
   "summary wall_ms=%.3f workers=%u sources=%llu directory_ms=%.3f open_ms=%.3f extract_ms=%.3f crc_ms=%.3f inflate_ms=%.3f scan_ms=%.3f wire_ms=%.3f digest_ms=%.3f stage_sum_ms=%.3f",
   wall_ns*kNsToMs,l.workers,static_cast<unsigned long long>(tasks.size()),directory_ns*kNsToMs,
   totals.open_ns*kNsToMs,totals.inflate_ns*kNsToMs,totals.crc_ns*kNsToMs,
   (totals.inflate_ns>totals.crc_ns?totals.inflate_ns-totals.crc_ns:0)*kNsToMs,totals.scan_ns*kNsToMs,
   totals.wire_ns*kNsToMs,totals.digest_ns*kNsToMs,sum_ns*kNsToMs);
  stage_log(line);
 }
#endif
 for(size_t i=0;i<inputs.size();++i)if(!same(ids[i],identity(inputs[i].apk)))fail("APK identity changed during scan");
 out.ordered=std::move(staged);return out;
}
}
