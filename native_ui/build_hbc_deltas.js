'use strict';
// Builds Hermes HBC v89 deltas for PS5 native Voice Chat panel Discord Go Live UI
// inside NPXS40036 (rnps-action-cards) — zero NPXS40003 patches needed!
//
// Per firmware (13.60 & 13.20), patches two functions in one rebuild():
//   1. More module factory (13.60 F40853 / 13.20 F40757) at ip 656:
//      harvests React, UI lib (PopupCTA/CTAButton), jsx-runtime, webpack require,
//      useChannel, AC constants, and menu styles into globalThis.__dngVcInit(refs).
//   2. VoiceChatButtons useMemo (13.60 F40827 / 13.20 F40731) at ip 346:
//      calls globalThis.__dngVcButtons(buttons, channelType) right before .map
//      to insert our top-level Go Live PopupCTA button right before More ('...').
//
// Emits src/hbc_deltas_embed.h (~1.3 KB delta per firmware, verified byte-identical).
const fs = require('fs');
const path = require('path');

// HBC_TOOLS_DIR: folder with hbc.js, hbc_rebuild.js and make_delta.js.
// HBC_DUMPS_DIR: folder with one subfolder per firmware, each holding rnps/NPXS40036.hbc.
function requireDir(name) {
  const dir = process.env[name];
  if (!dir || !fs.existsSync(dir)) {
    console.error(`Set ${name} to an existing folder (see the top of this script).`);
    process.exit(1);
  }
  return dir;
}
const WH_TOOLS = requireDir('HBC_TOOLS_DIR');
const KB_SPRX  = requireDir('HBC_DUMPS_DIR');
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

function patchVoiceChatPanel(inPath, fidMore, fidButtons, moreIp, envSlots, label, regBase = 20) {
  const h = new HBC(inPath);
  const strInitId    = h.header.stringCount;     // "__dngVcInit"
  const strButtonsId = h.header.stringCount + 1; // "__dngVcButtons"

  // --- Hook 1: More module factory at moreIp (78 bytes, uses dead regBase..regBase+4) ---
  const fMore = h.functions[fidMore];
  const origMore = Buffer.from(h.buf.subarray(fMore.offset, fMore.offset + fMore.size));
  const insMore = h.disassemble(fidMore);
  const ccMore = insMore.find(i => i.ip === moreIp && i.op === 'CreateClosure');
  if (!ccMore) throw new Error(`${label}: F${fidMore} ip ${moreIp} is not CreateClosure`);

  const rGlob = regBase, rKey = regBase + 1, rFn = regBase + 2, rArr = regBase + 3, rTmp = regBase + 4;
  const moreParts = [
    Buffer.from([byName.NewArray.code, rArr, envSlots.length, 0]),
  ];
  for (let idx = 0; idx < envSlots.length; idx++) {
    moreParts.push(Buffer.from([
      byName.LoadFromEnvironment.code, rTmp, 1, envSlots[idx],
      byName.PutOwnByIndex.code, rArr, rTmp, idx,
    ]));
  }
  const callInit = Buffer.from([byName.Call2.code, rFn, rFn, 0, rArr]);
  moreParts.push(
    Buffer.from([byName.GetGlobalObject.code, rGlob]),
    encLoadConstString(rKey, strInitId),
    Buffer.from([byName.GetByVal.code, rFn, rGlob, rKey]),
    Buffer.from([byName.JmpFalse.code, 3 + callInit.length, rFn]),
    callInit,
  );
  const hookMore = Buffer.concat(moreParts);
  const newBodyMore = Buffer.concat([origMore.subarray(0, moreIp), hookMore, origMore.subarray(moreIp)]);

  // --- Hook 2: VoiceChatButtons useMemo at ip 346 (28 bytes, uses dead r3..r7, frame=15) ---
  const fBtn = h.functions[fidButtons];
  const origBtn = Buffer.from(h.buf.subarray(fBtn.offset, fBtn.offset + fBtn.size));
  const insBtn = h.disassemble(fidButtons);
  const g346 = insBtn.find(i => i.ip === 346 && i.op === 'GetByIdShort');
  if (!g346) throw new Error(`${label}: F${fidButtons} ip 346 is not GetByIdShort`);

  const btnTail = Buffer.from([
    byName.GetEnvironment.code, 6, 0,
    byName.LoadFromEnvironment.code, 6, 6, 0, // channelType
    byName.LoadConstUndefined.code, 7,
    byName.Call3.code, 5, 5, 7, 2, 6,        // __dngVcButtons(buttons, channelType)
  ]);
  const hookBtn = Buffer.concat([
    Buffer.from([byName.GetGlobalObject.code, 3]),
    encLoadConstString(4, strButtonsId),
    Buffer.from([byName.GetByVal.code, 5, 3, 4]),
    Buffer.from([byName.JmpFalse.code, 3 + btnTail.length, 5]),
    btnTail,
  ]);
  const newBodyBtn = Buffer.concat([origBtn.subarray(0, 346), hookBtn, origBtn.subarray(346)]);

  const { out: patched } = rebuild(inPath, {
    adds: [{ text: '__dngVcInit' }, { text: '__dngVcButtons' }],
    funcPatches: [
      { fid: fidMore,    newBody: newBodyMore },
      { fid: fidButtons, newBody: newBodyBtn },
    ],
  });

  // Sanity-check both patched functions disassemble cleanly with zero decode errors
  const tmp = path.join(REPO, 'out', `_tmp_${label}.hbc`);
  fs.mkdirSync(path.dirname(tmp), { recursive: true });
  fs.writeFileSync(tmp, patched);
  const h2 = new HBC(tmp);
  for (const fid of [fidMore, fidButtons]) {
    h2.disassemble(fid);
    if (h2.functions[fid].decodeErrors && h2.functions[fid].decodeErrors.length) {
      throw new Error(`${label}: F${fid} decodeErrors: ${h2.functions[fid].decodeErrors.join('; ')}`);
    }
  }
  fs.unlinkSync(tmp);

  const { blob: delta } = makeDelta(h.buf, patched);
  console.log(`[OK] ${label}: F${fidMore} (+${hookMore.length} B) + F${fidButtons} (+${hookBtn.length} B) -> delta ${delta.length} B (src=${h.buf.length}, dst=${patched.length})`);
  return { label, delta, srcLen: h.buf.length, dstLen: patched.length };
}

const results = [
  patchVoiceChatPanel(path.join(KB_SPRX, '13.60/rnps/NPXS40036.hbc'), 40853, 40827, 656, [1, 2, 16, 19, 7, 5, 15], 'ac_1360'),
  patchVoiceChatPanel(path.join(KB_SPRX, '13.42/rnps/NPXS40036.hbc'), 40853, 40827, 656, [1, 2, 16, 19, 7, 5, 15], 'ac_1342'),
  patchVoiceChatPanel(path.join(KB_SPRX, '13.40/rnps/NPXS40036.hbc'), 40853, 40827, 656, [1, 2, 16, 19, 7, 5, 15], 'ac_1340'),
  patchVoiceChatPanel(path.join(KB_SPRX, '13.20/rnps/NPXS40036.hbc'), 40757, 40731, 656, [1, 2, 16, 19, 7, 5, 15], 'ac_1320'),
  patchVoiceChatPanel(path.join(KB_SPRX, '12.70/rnps/NPXS40036.hbc'), 39269, 39243, 641, [1, 2, 15, 18, 7, 5, 14], 'ac_1270'),
  patchVoiceChatPanel(path.join(KB_SPRX, '12.20/rnps/NPXS40036.hbc'), 39237, 39211, 641, [1, 2, 15, 18, 7, 5, 14], 'ac_1220'),
  patchVoiceChatPanel(path.join(KB_SPRX, '12.00/rnps/NPXS40036.hbc'), 39221, 39195, 263, [0, 1, 10, 12, 6, 4, 9],  'ac_1200', 14),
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
