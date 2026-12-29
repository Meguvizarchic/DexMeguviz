// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

/*
 * The vendored libdeflate decoder, limited to streams that miniz is known to judge the same way:
 * stored blocks, and dynamic blocks whose three Huffman codes are complete and leave out the
 * reserved symbols. libdeflate also accepts some streams that miniz calls corrupt; those and
 * everything else outside the limit are refused here, and the caller lets miniz decide.
 */
#include "strict_inflate.h"

/*
 * The public functions are defined a second time by this include. Their names must not start with
 * dmg_, which the Android library exports.
 */
#define libdeflate_alloc_decompressor libdeflate_strict_unused_alloc
#define libdeflate_alloc_decompressor_ex libdeflate_strict_unused_alloc_ex
#define libdeflate_deflate_decompress libdeflate_strict_unused_decompress
#define libdeflate_deflate_decompress_ex libdeflate_strict_unused_decompress_ex
#define libdeflate_free_decompressor libdeflate_strict_unused_free
#include "lib/deflate_decompress.c"

static bool
complete_code(const u8 *lens, unsigned count)
{
	u32 used = 0;
	unsigned i;

	for (i = 0; i < count; i++)
		if (lens[i])
			used += (u32)1 << (DEFLATE_MAX_CODEWORD_LEN - lens[i]);
	return used == (u32)1 << DEFLATE_MAX_CODEWORD_LEN;
}

static bool
strict_precode_table(struct libdeflate_decompressor *d)
{
	return complete_code(d->u.precode_lens, DEFLATE_NUM_PRECODE_SYMS) &&
	       build_precode_decode_table(d);
}

/*
 * Runs before the litlen table overwrites the lengths, so it checks both codes. A static block
 * declares all 288 literal/length symbols and is refused with the reserved ones.
 */
static bool
strict_offset_table(struct libdeflate_decompressor *d, unsigned litlen_syms, unsigned offset_syms)
{
	return litlen_syms <= 286 && offset_syms <= 30 &&
	       complete_code(d->u.l.lens, litlen_syms) &&
	       complete_code(d->u.l.lens + litlen_syms, offset_syms) &&
	       build_offset_decode_table(d, litlen_syms, offset_syms);
}

#define build_precode_decode_table strict_precode_table
#define build_offset_decode_table strict_offset_table
#define FUNCNAME deflate_decompress_strict
#undef ATTRIBUTES
#undef EXTRACT_VARBITS
#undef EXTRACT_VARBITS8
#include "lib/decompress_template.h"

size_t
dmg_strict_inflate_state_size(void)
{
	return sizeof(struct libdeflate_decompressor);
}

int
dmg_strict_inflate(void *state, const void *in, size_t in_size, void *out, size_t out_size)
{
	memset(state, 0, sizeof(struct libdeflate_decompressor));
	return deflate_decompress_strict(state, in, in_size, out, out_size, NULL, NULL) == LIBDEFLATE_SUCCESS;
}
