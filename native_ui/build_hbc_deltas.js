'use strict';
// Builds Hermes HBC v89 deltas for PS5 native Control Center Discord Go Live UI:
//   - NPXS40003 (rnps-control-center): hooks F23931 (RTCService.getCardData)
//     to call globalThis.__dngPatchCard(card, channelType)
//   - NPXS40036 (rnps-action-cards): hooks F39327 (cardMenu dispatcher)
//     to call globalThis.__dngHandleAction(action, params)
//
// Emits src/hbc_deltas_embed.h (tiny ~1.5 KB deltas per bundle, verified byte-identical).
const fs = require('fs');
const path = require('path');

const WH_TOOLS = 'C:/Users/RebelGiraffe/Documents/dev/ps5-wh-widgets/tools';
const KB_SPRX  = process.env.HBC_DUMPS_DIR;
const REPO     = path.resolve(__dirname, '..');

const { HBC, loadOpcodes } = require(path.join(WH_TOOLS, 'hbc.js'));
const { rebuild }          = require(path.join(WH_TOOLS, 'hbc_rebuild.js'));
const { makeDelta }        = require(path.join(WH_TOOLS, 'make_delta.js'));

const { byName } = loadOpcodes();

function encLoadConstString(reg, strId) {
  if (strId <= 0xffff) {
    const b = Buffer.alloc(4);
    b[0] = byName.LoadConstString.code;
    b[1] = reg;
    b.writeUInt16LE(strId, 2);
    return b;
  } else {
    const b = Buffer.alloc(6);
    b[0] = byName.LoadConstStringLongIndex.code;
    b[1] = reg;
    b.writeUInt32LE(strId, 2);
    return b;
  }
}

function patchControlCenter(inPath, label) {
  const h = new HBC(inPath);
  const fid = 23931;
  const f = h.functions[fid];
  const orig = Buffer.from(h.buf.subarray(f.offset, f.offset + f.size));

  // Verify expected tail: ip 693 = CompleteGenerator (0x5d), ip 694 = Ret r2 (0x5a, 0x02)
  const insns = h.disassemble(fid);
  const cg = insns.find(i => i.op === 'CompleteGenerator' && i.ip === 693);
  if (!cg) throw new Error(`${label}: F${fid} ip 693 is not CompleteGenerator`);

  const strId = h.header.stringCount; // first appended string = "__dngPatchCard"
  // At ip 693 (right before CompleteGenerator; Ret r2), r3/r4/r5 are completely dead
  // and well within the stock frameSize (39) — hbc_rebuild does not resize frameSize.
  const rGlob = 3;
  const rKey  = 4;
  const rFn   = 5;

  // Hook snippet inserted right before CompleteGenerator (ip 693):
  //   GetGlobalObject rGlob
  //   LoadConstString rKey, "__dngPatchCard"
  //   GetByVal rFn, rGlob, rKey
  //   JmpFalse +skip, rFn
  //   Call3 rFn, rFn, r18 (undefined), r2 (card), r15 (channelType)
  const call3 = Buffer.from([byName.Call3.code, rFn, rFn, 18, 2, 15]);
  const jmpSkip = 3 + call3.length; // JmpFalse is 3 bytes
  const hook = Buffer.concat([
    Buffer.from([byName.GetGlobalObject.code, rGlob]),
    encLoadConstString(rKey, strId),
    Buffer.from([byName.GetByVal.code, rFn, rGlob, rKey]),
    Buffer.from([byName.JmpFalse.code, jmpSkip, rFn]),
    call3,
  ]);

  const head = Buffer.from(orig.subarray(0, 693));
  const tail = Buffer.from(orig.subarray(693));

  // Fix up any Jmp*Long in head whose target is >= 693 (L696, L699)
  let fixed = 0;
  for (const ins of insns) {
    if (ins.ip >= 693) break;
    if (ins.op.endsWith('Long') && ins.op.startsWith('J')) {
      const target = ins.ip + ins.args[0];
      if (target >= 693) {
        head.writeInt32LE(ins.args[0] + hook.length, ins.ip + 1);
        fixed++;
      }
    }
  }
  if (fixed !== 2) throw new Error(`${label}: expected 2 Jmp*Long fixups in F${fid}, got ${fixed}`);

  const newBody = Buffer.concat([head, hook, tail]);
  const { out: patched } = rebuild(inPath, {
    adds: [{ text: '__dngPatchCard' }],
    funcPatches: [{ fid, newBody }],
  });

  // Sanity-check patched bytecode disassembles cleanly
  const tmp = path.join(REPO, 'out', `_tmp_${label}.hbc`);
  fs.mkdirSync(path.dirname(tmp), { recursive: true });
  fs.writeFileSync(tmp, patched);
  const h2 = new HBC(tmp);
  const check = h2.disassemble(fid);
  if (h2.functions[fid].decodeErrors && h2.functions[fid].decodeErrors.length) {
    throw new Error(`${label}: decodeErrors: ${h2.functions[fid].decodeErrors.join('; ')}`);
  }
  fs.unlinkSync(tmp);

  const { blob: delta } = makeDelta(h.buf, patched);
  console.log(`[OK] ${label}: F${fid} (+${hook.length} B, ${check.length} insns) -> delta ${delta.length} B (src=${h.buf.length}, dst=${patched.length})`);
  return { label, delta, srcLen: h.buf.length, dstLen: patched.length, srcHash: h.buf.subarray(12, 32) };
}

function patchActionCards(inPath, fid, label) {
  const h = new HBC(inPath);
  const f = h.functions[fid];
  const orig = Buffer.from(h.buf.subarray(f.offset, f.offset + f.size));

  // Verify ip 16 is JmpTrue L21, r2
  const insns = h.disassemble(fid);
  const j16 = insns.find(i => i.ip === 16 && i.op === 'JmpTrue');
  if (!j16) throw new Error(`${label}: F${fid} ip 16 is not JmpTrue`);

  const strId = h.header.stringCount; // "__dngHandleAction"
  // At ip 16, only r0..r3 are live; r6/r7/r8 are unused and within stock frameSize (14).
  const rGlob = 6;
  const rKey  = 7;
  const rFn   = 8;

  // Hook snippet inserted at ip 16 (r2=action, r0=params, r3=undefined):
  //   GetGlobalObject rGlob
  //   LoadConstString rKey, "__dngHandleAction"
  //   GetByVal rFn, rGlob, rKey
  //   JmpFalse +skip1, rFn
  //   Call3 rFn, rFn, r3 (undefined), r2 (action), r0 (params)
  //   JmpFalse +skip2, rFn
  //   Ret r3
  const ret3  = Buffer.from([byName.Ret.code, 3]);
  const jmp2  = Buffer.from([byName.JmpFalse.code, 3 + ret3.length, rFn]);
  const call3 = Buffer.from([byName.Call3.code, rFn, rFn, 3, 2, 0]);
  const jmp1  = Buffer.from([byName.JmpFalse.code, 3 + call3.length + jmp2.length + ret3.length, rFn]);

  const hook = Buffer.concat([
    Buffer.from([byName.GetGlobalObject.code, rGlob]),
    encLoadConstString(rKey, strId),
    Buffer.from([byName.GetByVal.code, rFn, rGlob, rKey]),
    jmp1,
    call3,
    jmp2,
    ret3,
  ]);

  const newBody = Buffer.concat([orig.subarray(0, 16), hook, orig.subarray(16)]);
  const { out: patched } = rebuild(inPath, {
    adds: [{ text: '__dngHandleAction' }],
    funcPatches: [{ fid, newBody }],
  });

  const tmp = path.join(REPO, 'out', `_tmp_${label}.hbc`);
  fs.writeFileSync(tmp, patched);
  const h2 = new HBC(tmp);
  const check = h2.disassemble(fid);
  if (h2.functions[fid].decodeErrors && h2.functions[fid].decodeErrors.length) {
    throw new Error(`${label}: decodeErrors: ${h2.functions[fid].decodeErrors.join('; ')}`);
  }
  fs.unlinkSync(tmp);

  const { blob: delta } = makeDelta(h.buf, patched);
  console.log(`[OK] ${label}: F${fid} (+${hook.length} B, ${check.length} insns) -> delta ${delta.length} B (src=${h.buf.length}, dst=${patched.length})`);
  return { label, delta, srcLen: h.buf.length, dstLen: patched.length, srcHash: h.buf.subarray(12, 32) };
}

const results = [
  patchControlCenter(path.join(KB_SPRX, '13.60/rnps/NPXS40003.hbc'), 'cc_1360'),
  patchControlCenter(path.join(KB_SPRX, '13.20/cc_fw1320_51e20aef6226.hbc'), 'cc_1320'),
  patchActionCards(path.join(KB_SPRX, '13.60/rnps/NPXS40036.hbc'), 39327, 'ac_1360'),
  patchActionCards(path.join(KB_SPRX, '13.20/rnps/NPXS40036.hbc'), 39250, 'ac_1320'),
];

const lines = [
  '/* Auto-generated by native_ui/build_hbc_deltas.js — do not hand-edit. */',
  '#ifndef HBC_DELTAS_EMBED_H',
  '#define HBC_DELTAS_EMBED_H',
  '#include <stddef.h>',
  '#include <stdint.h>',
  '',
];

for (const r of results) {
  lines.push(`#define DNG_DELTA_${r.label.toUpperCase()}_SRC_LEN ${r.srcLen}ULL`);
  lines.push(`#define DNG_DELTA_${r.label.toUpperCase()}_DST_LEN ${r.dstLen}ULL`);
  lines.push(`static const uint8_t dng_delta_${r.label}[${r.delta.length}] = {`);
  for (let i = 0; i < r.delta.length; i += 16) {
    lines.push('    ' + Array.from(r.delta.subarray(i, i + 16)).map(b => `0x${b.toString(16).padStart(2, '0')}`).join(', ') + ',');
  }
  lines.push('};');
  lines.push('');
}

lines.push('#endif');
const outH = path.join(REPO, 'src', 'hbc_deltas_embed.h');
fs.writeFileSync(outH, lines.join('\n') + '\n');
console.log(`Wrote ${outH}`);
