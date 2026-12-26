/-
  Meridian sBPF v0 core semantics (model).

  A Lean model of the sBPF instruction subset the deployed Memo
  program actually executes, as censused by running the pinned
  ELF in the in-repo interpreter (proof/sbpf.py run_program) over
  the bridge's curated inputs: ALU64 add/sub/mul/or/and/lsh/rsh/
  xor/mov/arsh/neg (register and immediate forms), conditional
  jumps (eq/gt/ge/ne/sgt/sge and register forms) plus ja,
  ldx/stx at 1/2/4/8 bytes, lddw, call (internal, and syscall
  call sites resolved by relocation), callx, and exit. The only
  syscall reached on that path is sol_log_; the other log /
  memory / return-data syscalls the interpreter performs are
  modelled with the same stated effects, and anything else is a
  named fault, never a stubbed success. ALU32 and store-immediate
  share the ALU/store definitions (width / operand source) so
  the subset is closed under the interpreter's encoding, but no
  claim is made that Memo executes them.

  State mirrors the interpreter: 11 registers, pc as an
  instruction-slot index into .text, a call stack of frames
  (return pc, saved r6-r9, saved r10), byte-addressed region
  memory (bytecode+rodata read-only at 0x100000000, stack at
  0x200000000 with 4 KiB frames and gaps, heap at 0x300000000,
  input at 0x400000000), logs, and return data. A program is a
  pc-indexed instruction lookup plus a pc-indexed syscall table,
  which is exactly the shape proof/sbpf.py load_program produces
  after v0 relocations; a trace is a list of pcs, which is
  exactly the interpreter's trace format (run_program trace=True).

  Honest scope: the theorems are about this model. Determinism,
  fuel composition, trace-replay soundness, memory isolation,
  and frame restore are proved for the model. Agreement between
  this semantics and the interpreter / LiteSVM / Agave is
  exercised (proof/sbpf_trace.py), not proved. Model-to-ELF
  equivalence for the Memo acceptance rule is not proved: that
  still needs a refinement proof over the reachable slice under
  this semantics. This file is the object that proof would be
  stated against. The byte-level slice checker at the end
  (decodeSlot / decodeSlots / allSupportedSlots / progOfSlice,
  with decode classification and the runFuel_congr restriction
  lemma) is the first step of that refinement: real relocated
  ELF slots decode into this model, kernel-checked on the
  entrypoint slice (proof/sbpf_slice.py), which is still not
  whole-program equivalence. The packed whole-text form
  (progOfPacked / decodePacked / packedMem) and traceFuel,
  with replayTrace_traceFuel tying the generated trace to
  the replay checker, extend that to a whole .text and a
  complete bounded execution kernel-decided against the
  interpreter trace (proof/sbpf_whole_text.py); one input's
  execution agreeing is still not equivalence for all inputs.
  No CPI, no CU metering, stack-gap
  accesses are not faulted (matching the interpreter's stated
  limits).
-/
namespace MeridianSbpf

def mask64 : Nat := 2 ^ 64 - 1
def mask32 : Nat := 2 ^ 32 - 1

def programBase : Nat := 0x100000000
def stackBase : Nat := 0x200000000
def heapBase : Nat := 0x300000000
def inputBase : Nat := 0x400000000
def stackFrame : Nat := 4096
def stackGap : Nat := 4096
def heapSize : Nat := 32 * 1024
def maxCallDepth : Nat := 64

/-- Immediate operand as an unsigned 64-bit value. -/
def u64 (i : Int) : Nat := (i % 2 ^ 64).toNat

/-- Signed reading of a 64-bit register value. -/
def toSigned (a : Nat) : Int :=
  if a < 2 ^ 63 then (a : Int) else (a : Int) - 2 ^ 64

/-- Syscalls with stated effects. `unknown` carries the
    relocation symbol hash the interpreter could not name; it
    faults, it does not return 0. -/
inductive Syscall where
  | abort
  | log
  | log64
  | logPubkey
  | memcpy
  | memmove
  | memset
  | memcmp
  | setReturnData
  | getReturnData
  | unknown (hash : Nat)
deriving DecidableEq

/-- Instruction subset. `alu wide code dst src imm useReg`:
    code is the sBPF ALU operation nibble (0 add, 1 sub, 2 mul,
    3 div, 4 or, 5 and, 6 lsh, 7 rsh, 8 neg, 9 mod, 10 xor,
    11 mov, 12 arsh). `jump code dst src imm off useReg`: code
    0 ja, 1 jeq, 2 jgt, 3 jge, 4 jset, 5 jne, 6 jsgt, 7 jsge,
    10 jlt, 11 jle, 12 jslt, 13 jsle. Memory sizes are bytes. -/
inductive Insn where
  | alu (wide : Bool) (code dst src : Nat) (imm : Int)
      (useReg : Bool)
  | jump (code dst src : Nat) (imm : Int) (off : Int)
      (useReg : Bool)
  | load (size dst src : Nat) (off : Int)
  | storeImm (size dst : Nat) (off : Int) (imm : Int)
  | storeReg (size dst src : Nat) (off : Int)
  | lddw (dst : Nat) (imm64 : Nat)
  | callImm (imm : Int)
  | callx (reg : Nat)
  | exit
  | unsupported (op : Nat)
deriving DecidableEq

/-- Memory access size in bytes from the opcode size bits. -/
def memSize (op : Nat) : Nat :=
  match op / 8 % 4 with
  | 0 => 4 | 1 => 2 | 2 => 1 | _ => 8

/-- Decode one instruction from its fields (opcode byte,
    dst/src nibbles, i16 offset, i32 immediate, and the second
    slot's immediate for lddw). Total: opcodes outside the
    subset decode to `unsupported`, which faults by name.
    Endian conversion (0xD4/0xDC) is outside the executed
    subset and decodes to `unsupported`. -/
def decode (op dst src : Nat) (off imm nextImm : Int) : Insn :=
  if op = 0x95 then .exit
  else if op = 0x85 then .callImm imm
  else if op = 0x8D then
    .callx (if 0 ≤ imm ∧ imm ≤ 10 then imm.toNat else src)
  else if op = 0x18 then
    .lddw dst ((u64 nextImm % 2 ^ 32) * 2 ^ 32 + u64 imm % 2 ^ 32)
  else if op % 8 = 7 ∨ op % 8 = 4 then
    -- ALU64 (class 7) / ALU32 (class 4); bit 3 selects register
    -- operand, high nibble is the operation code.
    if op / 16 = 13 then .unsupported op
    else .alu (op % 8 = 7) (op / 16) dst src imm (op / 8 % 2 = 1)
  else if op % 8 = 5 then
    .jump (op / 16) dst src imm off (op / 8 % 2 = 1)
  else if op % 8 = 1 ∨ op % 8 = 2 ∨ op % 8 = 3 then
    if op % 8 = 1 then .load (memSize op) dst src off
    else if op % 8 = 2 then .storeImm (memSize op) dst off imm
    else .storeReg (memSize op) dst src off
  else .unsupported op

structure Frame where
  retPc : Nat
  saved6 : Nat
  saved7 : Nat
  saved8 : Nat
  saved9 : Nat
  saved10 : Nat
deriving DecidableEq

/-- Region: base, size, writable. -/
abbrev Region := Nat × Nat × Bool

structure State where
  regs : Nat → Nat
  pc : Nat
  stack : List Frame
  mem : Nat → Nat
  regions : List Region
  logs : List (List Nat)
  returnData : List Nat

/-- A loaded program: instruction and syscall lookups by pc
    (the interpreter's relocated text + syscall table), plus
    the image geometry callx needs. -/
structure Prog where
  insnAt : Nat → Option Insn
  syscallAt : Nat → Option Syscall
  textOffset : Nat
  imageLen : Nat
  textLen : Nat

inductive Fault where
  | pcOutOfText (pc : Nat)
  | unsupportedOpcode (op : Nat)
  | unsupportedAlu (code : Nat)
  | unsupportedJump (code : Nat)
  | unknownSyscall (hash : Nat)
  | abort
  | callDepth
  | badJump
  | badCallx (target : Nat)
  | unmappedRead (addr size : Nat)
  | unmappedWrite (addr size : Nat)
  | roWrite (addr : Nat)
deriving DecidableEq

inductive Outcome where
  | running (s : State)
  | halted (r0 : Nat) (s : State)
  | fault (f : Fault) (s : State)

/-- Entry state matching the interpreter: r1 = input base,
    r10 = first stack frame top, other registers 0. -/
def initState (imageLen inputLen : Nat) (mem : Nat → Nat) :
    State where
  regs := fun i =>
    if i = 1 then inputBase
    else if i = 10 then stackBase + stackFrame
    else 0
  pc := 0
  stack := []
  mem := mem
  regions := [
    (programBase, imageLen, false),
    (stackBase,
      stackFrame + maxCallDepth * (stackFrame + stackGap), true),
    (heapBase, heapSize, true),
    (inputBase, inputLen, true)]
  logs := []
  returnData := []

def setReg (s : State) (i v : Nat) : State :=
  { s with regs := fun j => if j = i then v else s.regs j }

theorem setReg_self (s : State) (i v : Nat) :
    (setReg s i v).regs i = v := by simp [setReg]

theorem setReg_other (s : State) {i j : Nat} (h : j ≠ i)
    (v : Nat) : (setReg s i v).regs j = s.regs j := by
  simp [setReg, h]

/-- Whole access inside one region; writes need writable. -/
def accessOk : List Region → Nat → Nat → Bool → Bool
  | [], _, _, _ => false
  | (base, size, writable) :: rest, addr, len, write =>
      (base ≤ addr && addr + len ≤ base + size
        && (!write || writable))
      || accessOk rest addr len write

/-- Little-endian byte list of a value, `size` bytes. -/
def toBytes : Nat → Nat → List Nat
  | 0, _ => []
  | n + 1, v => v % 256 :: toBytes n (v / 256)

theorem toBytes_length (n v : Nat) :
    (toBytes n v).length = n := by
  induction n generalizing v with
  | zero => rfl
  | succ n ih => simp [toBytes, ih]

/-- Read `size` bytes little-endian. -/
def readBytes (mem : Nat → Nat) (addr : Nat) : Nat → Nat
  | 0 => 0
  | n + 1 => mem addr % 256 + 256 * readBytes mem (addr + 1) n

/-- Read a byte list (syscall log / copy source snapshot). -/
def readList (mem : Nat → Nat) (addr : Nat) : Nat → List Nat
  | 0 => []
  | n + 1 => mem addr % 256 :: readList mem (addr + 1) n

theorem readList_length (mem : Nat → Nat) (addr n : Nat) :
    (readList mem addr n).length = n := by
  induction n generalizing addr with
  | zero => rfl
  | succ n ih => simp [readList, ih]

/-- Write a byte list at addr, returning the new memory
    function. Bytes outside the written range are unchanged
    (writeBytes_other below): that is the isolation fact a
    no-account-writes argument would build on. -/
def writeBytes (mem : Nat → Nat) : Nat → List Nat → Nat → Nat
  | _, [], a => mem a
  | addr, b :: rest, a =>
      if a = addr then b % 256
      else writeBytes mem (addr + 1) rest a

theorem writeBytes_other (mem : Nat → Nat) (addr : Nat)
    (bytes : List Nat) {a : Nat}
    (h : a < addr ∨ addr + bytes.length ≤ a) :
    writeBytes mem addr bytes a = mem a := by
  induction bytes generalizing addr with
  | nil => rfl
  | cons b rest ih =>
      simp only [writeBytes]
      have hne : a ≠ addr := by
        simp only [List.length_cons] at h
        rcases h with h | h <;> omega
      simp only [hne, ↓reduceIte]
      apply ih
      simp only [List.length_cons] at h
      rcases h with h | h
      · left; omega
      · right; omega

/-- ALU operation on width-masked operands. Division and
    modulo by zero keep the classic eBPF result (0 / dividend),
    shifts mask to the operand width, arithmetic shift sign
    extends. Result is not yet width-truncated. -/
def aluOp (wide : Bool) (code a b : Nat) : Option Nat :=
  let bits := if wide then 64 else 32
  let mask := if wide then mask64 else mask32
  let a := a % (mask + 1)
  let b := b % (mask + 1)
  match code with
  | 0 => some (a + b)
  | 1 => some (a + (mask + 1) - b)
  | 2 => some (a * b)
  | 3 => some (if b = 0 then 0 else a / b)
  | 4 => some (Nat.lor a b)
  | 5 => some (Nat.land a b)
  | 6 => some (a <<< (b % bits))
  | 7 => some (a >>> (b % bits))
  | 9 => some (if b = 0 then a else a % b)
  | 10 => some (Nat.xor a b)
  | 11 => some b
  | 12 =>
      some (if a < 2 ^ (bits - 1) then a >>> (b % bits)
            else mask - ((mask - a) >>> (b % bits)))
  | _ => none

theorem aluOp_add_wrap (a b : Nat) :
    aluOp true 0 a b = some (a % 2 ^ 64 + b % 2 ^ 64) := by
  simp [aluOp, mask64]

theorem aluOp_div_zero (a : Nat) :
    aluOp true 3 a 0 = some 0 := by simp [aluOp, mask64]

theorem aluOp_mod_zero (a : Nat) :
    aluOp true 9 a 0 = some (a % 2 ^ 64) := by
  simp [aluOp, mask64]

theorem aluOp_shift_masked (a b : Nat) :
    aluOp true 6 a b
      = some ((a % 2 ^ 64) <<< (b % 2 ^ 64 % 64)) := by
  simp [aluOp, mask64]

theorem aluOp_mov (a b : Nat) :
    aluOp true 11 a b = some (b % 2 ^ 64) := by
  simp [aluOp, mask64]

/-- Jump condition. `none` is an unsupported code. -/
def jumpTaken (code a b : Nat) : Option Bool :=
  match code with
  | 0 => some true
  | 1 => some (a = b)
  | 2 => some (b < a)
  | 3 => some (b ≤ a)
  | 4 => some (Nat.land a b ≠ 0)
  | 5 => some (a ≠ b)
  | 6 => some (toSigned b < toSigned a)
  | 7 => some (toSigned b ≤ toSigned a)
  | 10 => some (a < b)
  | 11 => some (a ≤ b)
  | 12 => some (toSigned a < toSigned b)
  | 13 => some (toSigned a ≤ toSigned b)
  | _ => none

/-- Relative pc arithmetic: fault rather than wrap. -/
def relPc (pc : Nat) (delta : Int) : Option Nat :=
  let target : Int := (pc : Int) + 1 + delta
  if 0 ≤ target then some target.toNat else none

def loadStep (s : State) (size dst addr : Nat) : Outcome :=
  if accessOk s.regions addr size false then
    .running { setReg s dst (readBytes s.mem addr size) with
      pc := s.pc + 1 }
  else .fault (.unmappedRead addr size) s

def storeStep (s : State) (size addr value : Nat) : Outcome :=
  if accessOk s.regions addr size true then
    .running { s with
      mem := writeBytes s.mem addr (toBytes size value)
      pc := s.pc + 1 }
  else if accessOk s.regions addr size false then
    .fault (.roWrite addr) s
  else .fault (.unmappedWrite addr size) s

/-- A store step changes no byte outside the stored range.
    In particular a store into stack/heap/input leaves every
    bytecode/rodata byte as it was. -/
theorem storeStep_isolation {s : State} {size addr value : Nat}
    {s' : State} (h : storeStep s size addr value = .running s')
    {a : Nat} (ha : a < addr ∨ addr + size ≤ a) :
    s'.mem a = s.mem a := by
  unfold storeStep at h
  split at h
  · injection h with h'
    subst h'
    show writeBytes s.mem addr (toBytes size value) a = s.mem a
    apply writeBytes_other
    rwa [toBytes_length]
  · split at h <;> simp at h

/-- Syscall step with stated effects, mirroring the
    interpreter. Log bytes are recorded as byte lists; the
    interpreter decodes them as UTF-8 with replacement, which
    is a rendering choice, not semantics. -/
def syscallStep (s : State) (sys : Syscall) : Outcome :=
  let next (s' : State) : Outcome :=
    .running { s' with pc := s.pc + 1 }
  match sys with
  | .abort => .fault .abort s
  | .unknown hash => .fault (.unknownSyscall hash) s
  | .log =>
      if accessOk s.regions (s.regs 1) (s.regs 2) false then
        next (setReg { s with
          logs := s.logs ++ [readList s.mem (s.regs 1)
            (s.regs 2)] } 0 0)
      else .fault (.unmappedRead (s.regs 1) (s.regs 2)) s
  | .log64 =>
      next (setReg { s with
        logs := s.logs ++ [[s.regs 1, s.regs 2, s.regs 3,
          s.regs 4, s.regs 5]] } 0 0)
  | .logPubkey =>
      if accessOk s.regions (s.regs 1) 32 false then
        next (setReg { s with
          logs := s.logs ++ [readList s.mem (s.regs 1) 32] } 0 0)
      else .fault (.unmappedRead (s.regs 1) 32) s
  | .memcpy | .memmove =>
      if accessOk s.regions (s.regs 2) (s.regs 3) false
          && accessOk s.regions (s.regs 1) (s.regs 3) true then
        next (setReg { s with
          mem := writeBytes s.mem (s.regs 1)
            (readList s.mem (s.regs 2) (s.regs 3)) }
          0 (s.regs 1))
      else .fault (.unmappedWrite (s.regs 1) (s.regs 3)) s
  | .memset =>
      if accessOk s.regions (s.regs 1) (s.regs 3) true then
        next (setReg { s with
          mem := writeBytes s.mem (s.regs 1)
            (List.replicate (s.regs 3) (s.regs 2 % 256)) }
          0 (s.regs 1))
      else .fault (.unmappedWrite (s.regs 1) (s.regs 3)) s
  | .memcmp =>
      if accessOk s.regions (s.regs 1) (s.regs 3) false
          && accessOk s.regions (s.regs 2) (s.regs 3) false then
        let a := readList s.mem (s.regs 1) (s.regs 3)
        let b := readList s.mem (s.regs 2) (s.regs 3)
        next (setReg s 0
          (if a = b then 0 else if b < a then 1 else mask64))
      else .fault (.unmappedRead (s.regs 1) (s.regs 3)) s
  | .setReturnData =>
      if accessOk s.regions (s.regs 1) (s.regs 2) false then
        next (setReg { s with
          returnData := readList s.mem (s.regs 1) (s.regs 2) }
          0 0)
      else .fault (.unmappedRead (s.regs 1) (s.regs 2)) s
  | .getReturnData =>
      let take := min (s.regs 2) s.returnData.length
      if accessOk s.regions (s.regs 1) take true then
        next (setReg { s with
          mem := writeBytes s.mem (s.regs 1)
            (s.returnData.take take) }
          0 s.returnData.length)
      else .fault (.unmappedWrite (s.regs 1) take) s

/-- Push a call frame: return pc, callee-saved r6-r9 and r10
    saved, r10 advanced one gapped frame. -/
def callTo (s : State) (target : Nat) : Outcome :=
  if maxCallDepth ≤ s.stack.length then .fault .callDepth s
  else
    let frame : Frame := {
      retPc := s.pc + 1
      saved6 := s.regs 6
      saved7 := s.regs 7
      saved8 := s.regs 8
      saved9 := s.regs 9
      saved10 := s.regs 10 }
    .running { setReg s 10
        (s.regs 10 + stackFrame + stackGap) with
      pc := target
      stack := frame :: s.stack }

/-- One instruction step. Total and deterministic by
    construction; step_deterministic states it for the receipt. -/
def step (prog : Prog) (s : State) : Outcome :=
  match prog.insnAt s.pc with
  | none => .fault (.pcOutOfText s.pc) s
  | some insn =>
    match insn with
    | .unsupported op => .fault (.unsupportedOpcode op) s
    | .exit =>
        match s.stack with
        | [] => .halted (s.regs 0) s
        | frame :: rest =>
            let s1 := setReg s 6 frame.saved6
            let s2 := setReg s1 7 frame.saved7
            let s3 := setReg s2 8 frame.saved8
            let s4 := setReg s3 9 frame.saved9
            let s5 := setReg s4 10 frame.saved10
            .running { s5 with pc := frame.retPc, stack := rest }
    | .alu wide code dst src imm useReg =>
        if code = 8 then
          let mask := if wide then mask64 else mask32
          .running { setReg s dst
              ((mask + 1 - s.regs dst % (mask + 1))
                % (mask + 1)) with pc := s.pc + 1 }
        else
          let operand := if useReg then s.regs src else u64 imm
          match aluOp wide code (s.regs dst) operand with
          | none => .fault (.unsupportedAlu code) s
          | some value =>
              let mask := if wide then mask64 else mask32
              .running { setReg s dst (value % (mask + 1)) with
                pc := s.pc + 1 }
    | .jump code dst src imm off useReg =>
        let operand := if useReg then s.regs src else u64 imm
        match jumpTaken code (s.regs dst) operand with
        | none => .fault (.unsupportedJump code) s
        | some false => .running { s with pc := s.pc + 1 }
        | some true =>
            match relPc s.pc off with
            | none => .fault .badJump s
            | some target => .running { s with pc := target }
    | .load size dst src off =>
        loadStep s size dst
          ((s.regs src : Int) + off).toNat
    | .storeImm size dst off imm =>
        storeStep s size ((s.regs dst : Int) + off).toNat
          (u64 imm)
    | .storeReg size dst src off =>
        storeStep s size ((s.regs dst : Int) + off).toNat
          (s.regs src)
    | .lddw dst imm64 =>
        .running { setReg s dst (imm64 % 2 ^ 64) with
          pc := s.pc + 2 }
    | .callImm imm =>
        match prog.syscallAt s.pc with
        | some sys => syscallStep s sys
        | none =>
            match relPc s.pc imm with
            | none => .fault .badJump s
            | some target => callTo s target
    | .callx reg =>
        let target := s.regs reg
        if programBase ≤ target
            ∧ target < programBase + prog.imageLen then
          callTo s ((target - programBase - prog.textOffset) / 8)
        else if target < prog.textLen then
          callTo s (target / 8)
        else .fault (.badCallx target) s

theorem step_deterministic (prog : Prog) (s : State)
    {o1 o2 : Outcome}
    (h1 : step prog s = o1) (h2 : step prog s = o2) :
    o1 = o2 := by rw [← h1, h2]

/-- Exit with a frame on the stack restores the return pc and
    the callee-saved registers r6-r9 and r10. -/
theorem exit_restores_frame (prog : Prog) (s : State)
    (frame : Frame) (rest : List Frame)
    (hinsn : prog.insnAt s.pc = some .exit)
    (hstack : s.stack = frame :: rest) :
    ∃ s', step prog s = .running s'
      ∧ s'.pc = frame.retPc
      ∧ s'.stack = rest
      ∧ s'.regs 6 = frame.saved6
      ∧ s'.regs 7 = frame.saved7
      ∧ s'.regs 8 = frame.saved8
      ∧ s'.regs 9 = frame.saved9
      ∧ s'.regs 10 = frame.saved10 := by
  unfold step
  rw [hinsn, hstack]
  refine ⟨_, rfl, rfl, rfl, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [setReg]

/-- Fuel-bounded execution. `running` at fuel 0 means fuel
    exhausted before halt or fault, not success. -/
def runFuel (prog : Prog) : Nat → State → Outcome
  | 0, s => .running s
  | n + 1, s =>
      match step prog s with
      | .running s' => runFuel prog n s'
      | o => o

theorem runFuel_deterministic (prog : Prog) (n : Nat)
    (s : State) {o1 o2 : Outcome}
    (h1 : runFuel prog n s = o1)
    (h2 : runFuel prog n s = o2) : o1 = o2 := by
  rw [← h1, h2]

/-- Fuel composition: running m steps then n more is running
    m + n steps, and a halt or fault inside the first m is
    final. -/
theorem runFuel_append (prog : Prog) :
    ∀ (m n : Nat) (s : State),
      runFuel prog (m + n) s =
        match runFuel prog m s with
        | .running s' => runFuel prog n s'
        | o => o := by
  intro m
  induction m with
  | zero => intro n s; simp [runFuel]
  | succ m ih =>
      intro n s
      have h : m + 1 + n = (m + n) + 1 := by omega
      rw [h]
      show (match step prog s with
            | .running s' => runFuel prog (m + n) s'
            | o => o) = _
      show _ = (match (match step prog s with
            | .running s' => runFuel prog m s'
            | o => o) with
            | .running s' => runFuel prog n s'
            | o => o)
      cases hstep : step prog s with
      | running s' => exact ih n s'
      | halted r0 s' => rfl
      | fault f s' => rfl

/-- Replay a pc trace (the interpreter's trace format) against
    the semantics. The trace lists the pc of every executed
    instruction in order; replay checks each pc against the
    state the semantics is actually in, and refuses a trace
    that continues past a halt or fault. `some o` is the
    outcome after exactly the traced instructions. -/
def replayTrace (prog : Prog) (s : State) :
    List Nat → Option Outcome
  | [] => some (.running s)
  | [p] =>
      if s.pc = p then some (step prog s) else none
  | p :: q :: ps =>
      if s.pc = p then
        match step prog s with
        | .running s' => replayTrace prog s' (q :: ps)
        | _ => none
      else none

/-- Trace-checker soundness: an accepted trace is a real
    execution prefix of exactly its length under the semantics,
    ending in the outcome replay reports. -/
theorem replayTrace_sound (prog : Prog) :
    ∀ (pcs : List Nat) (s : State) (o : Outcome),
      replayTrace prog s pcs = some o →
      runFuel prog pcs.length s = o := by
  intro pcs
  induction pcs with
  | nil =>
      intro s o h
      simp [replayTrace] at h
      subst h
      rfl
  | cons p ps ih =>
      intro s o h
      cases ps with
      | nil =>
          simp only [replayTrace] at h
          split at h
          · injection h with h'
            subst h'
            show runFuel prog 1 s = step prog s
            unfold runFuel
            cases step prog s <;> rfl
          · simp at h
      | cons q ps =>
          simp only [replayTrace] at h
          split at h
          · rename_i hpc
            cases hstep : step prog s with
            | running s' =>
                rw [hstep] at h
                have := ih s' o h
                show runFuel prog (ps.length + 2) s = o
                have hlen : ps.length + 2 = (ps.length + 1) + 1 := by
                  omega
                rw [hlen]
                show (match step prog s with
                      | .running s'' =>
                          runFuel prog (ps.length + 1) s''
                      | o' => o') = o
                rw [hstep]
                exact this
            | halted r0 s' =>
                rw [hstep] at h
                simp at h
            | fault f s' =>
                rw [hstep] at h
                simp at h
          · simp at h

/-- An accepted non-empty trace starts at the state's pc. -/
theorem replayTrace_head (prog : Prog) (p : Nat)
    (ps : List Nat) (s : State) (o : Outcome)
    (h : replayTrace prog s (p :: ps) = some o) :
    s.pc = p := by
  cases ps with
  | nil =>
      simp only [replayTrace] at h
      split at h
      · assumption
      · simp at h
  | cons q ps =>
      simp only [replayTrace] at h
      split at h
      · assumption
      · simp at h

/-- Whether a decoded instruction is inside the modelled
    subset (anything but `unsupported`). -/
def isSupported : Insn → Bool
  | .alu _ _ _ _ _ _ => true
  | .jump _ _ _ _ _ _ => true
  | .load _ _ _ _ => true
  | .storeImm _ _ _ _ => true
  | .storeReg _ _ _ _ => true
  | .lddw _ _ => true
  | .callImm _ => true
  | .callx _ => true
  | .exit => true
  | .unsupported _ => false

/-- Opcode bytes that decode inside the subset, stated on the
    byte alone: exit / call / callx / lddw, ALU classes except
    the endian code 13, jumps, and the load/store classes.
    Everything else (including endian 0xD4/0xDC and the 0x00
    second slot of an lddw, if execution ever lands on it)
    decodes to `unsupported` and faults by name. -/
def supportedOpcode (op : Nat) : Bool :=
  op = 0x95 || op = 0x85 || op = 0x8D || op = 0x18
    || ((op % 8 = 7 || op % 8 = 4) && !(op / 16 = 13))
    || op % 8 = 5 || op % 8 = 1 || op % 8 = 2 || op % 8 = 3

/-- Decode classification is exact: for every opcode byte and
    every field assignment, the decoded instruction is inside
    the subset exactly when the byte is a supported opcode.
    This is the statement a slice checker over real ELF bytes
    relies on; it is about `decode`, not about any ELF. -/
theorem decode_supported_iff (op dst src : Nat)
    (off imm nextImm : Int) :
    isSupported (decode op dst src off imm nextImm)
      = supportedOpcode op := by
  unfold decode supportedOpcode
  split
  · simp_all [isSupported]
  · split
    · simp_all [isSupported]
    · split
      · simp_all [isSupported]
      · split
        · simp_all [isSupported]
        · split
          · split <;> simp_all [isSupported] <;> omega
          · split
            · simp_all [isSupported] <;> omega
            · split
              · split
                · simp only [isSupported]
                  simp_all
                · split <;> simp only [isSupported] <;> simp_all
              · simp_all [isSupported] <;> omega

/-- Byte at index `i` of an instruction slot, 0 past the end,
    reduced to a byte. Slots from a real ELF are 8 bytes; the
    total definition keeps the checker decidable on any input
    list, short slots included. -/
def byteAt (slot : List Nat) (i : Nat) : Nat :=
  (slot[i]?).getD 0 % 256

/-- Sign-extend a 16-bit field value. -/
def s16 (v : Nat) : Int :=
  if v % 65536 < 32768 then (v % 65536 : Int)
  else (v % 65536 : Int) - 65536

/-- Sign-extend a 32-bit field value. -/
def s32 (v : Nat) : Int :=
  if v % 4294967296 < 2147483648 then (v % 4294967296 : Int)
  else (v % 4294967296 : Int) - 4294967296

/-- The i16 offset field (bytes 2-3, little-endian). -/
def slotOff (slot : List Nat) : Int :=
  s16 (byteAt slot 2 + 256 * byteAt slot 3)

/-- The i32 immediate field (bytes 4-7, little-endian). -/
def slotImm (slot : List Nat) : Int :=
  s32 (byteAt slot 4 + 256 * byteAt slot 5
    + 65536 * byteAt slot 6 + 16777216 * byteAt slot 7)

/-- Decode one raw 8-byte slot (plus the following slot, whose
    immediate completes an lddw) exactly as the interpreter
    reads it: opcode byte, dst/src nibbles, i16 offset, i32
    immediate. This is the byte-level entry point the slice
    checker runs over relocated ELF text. -/
def decodeSlot (slot next : List Nat) : Insn :=
  decode (byteAt slot 0) (byteAt slot 1 % 16)
    (byteAt slot 1 / 16) (slotOff slot) (slotImm slot)
    (slotImm next)

theorem decodeSlot_eq_decode (slot next : List Nat) :
    decodeSlot slot next
      = decode (byteAt slot 0) (byteAt slot 1 % 16)
          (byteAt slot 1 / 16) (slotOff slot) (slotImm slot)
          (slotImm next) := rfl

/-- A slot decodes inside the subset exactly when its opcode
    byte is a supported opcode, whatever the other bytes are. -/
theorem decodeSlot_supported_iff (slot next : List Nat) :
    isSupported (decodeSlot slot next)
      = supportedOpcode (byteAt slot 0) :=
  decode_supported_iff _ _ _ _ _ _

/-- Decode a slot list at instruction starts: an lddw consumes
    the following slot as its second half, so that slot is not
    decoded as an instruction (its opcode byte is usually
    0x00, which is unsupported if execution lands on it; the
    pc-indexed `progOfSlice` below still decodes it that way,
    matching the interpreter). Fuel is the slot count. -/
def decodeSlotsFuel : Nat → List (List Nat) → List Insn
  | 0, _ => []
  | _ + 1, [] => []
  | n + 1, slot :: rest =>
      decodeSlot slot (rest.head?.getD [])
        :: decodeSlotsFuel n
            (if byteAt slot 0 = 0x18 then rest.drop 1 else rest)

def decodeSlots (slots : List (List Nat)) : List Insn :=
  decodeSlotsFuel slots.length slots

/-- Slice checker: every instruction start in the slot list
    decodes inside the modelled subset. -/
def allSupportedSlots (slots : List (List Nat)) : Bool :=
  (decodeSlots slots).all isSupported

/-- Checker soundness: an accepted slot list has no
    unsupported instruction at any instruction start. The
    converse is not needed by the receipt and not stated. -/
theorem allSupportedSlots_sound {slots : List (List Nat)}
    (h : allSupportedSlots slots = true)
    {insn : Insn} (hmem : insn ∈ decodeSlots slots) :
    isSupported insn = true := by
  unfold allSupportedSlots at h
  rw [List.all_eq_true] at h
  exact h insn hmem

/-- A program built from a contiguous slice of relocated ELF
    text: `slots` are the raw 8-byte slots starting at
    `basePc`, `syscalls` the relocation-bound call sites by
    absolute pc. Outside the slice there is no instruction, so
    stepping out of the slice faults `pcOutOfText` rather than
    silently continuing; agreement with the full program while
    execution stays inside is `runFuel_congr` below. -/
def progOfSlice (basePc : Nat) (slots : List (List Nat))
    (syscalls : List (Nat × Syscall))
    (textOffset imageLen textLen : Nat) : Prog where
  insnAt := fun pc =>
    if basePc ≤ pc then
      (slots[pc - basePc]?).map (fun slot =>
        decodeSlot slot ((slots[pc - basePc + 1]?).getD []))
    else none
  syscallAt := fun pc => syscalls.lookup pc
  textOffset := textOffset
  imageLen := imageLen
  textLen := textLen

/-- The slice program's instruction at `basePc + i` is the
    decode of slot `i` (with slot `i + 1` completing an lddw). -/
theorem progOfSlice_insnAt (basePc i : Nat)
    (slots : List (List Nat)) (syscalls : List (Nat × Syscall))
    (textOffset imageLen textLen : Nat) (slot : List Nat)
    (h : slots[i]? = some slot) :
    (progOfSlice basePc slots syscalls textOffset imageLen
        textLen).insnAt (basePc + i)
      = some (decodeSlot slot ((slots[i + 1]?).getD [])) := by
  simp [progOfSlice, h]

/-- Step congruence: two programs that agree on the instruction
    and syscall at the current pc, and on image geometry, take
    the same step. -/
theorem step_congr {p q : Prog} {s : State}
    (hinsn : p.insnAt s.pc = q.insnAt s.pc)
    (hsys : p.syscallAt s.pc = q.syscallAt s.pc)
    (htext : p.textOffset = q.textOffset)
    (himage : p.imageLen = q.imageLen)
    (hlen : p.textLen = q.textLen) :
    step p s = step q s := by
  unfold step
  rw [hinsn, hsys, htext, himage, hlen]

/-- Restriction lemma: if two programs agree at every pc of
    every state satisfying `P`, and `P` is preserved by running
    steps of `p`, then fuel-bounded execution agrees for any
    fuel from a `P` state. Instantiated with `p` the full
    program, `q` a `progOfSlice`, and `P` "pc inside the slice
    and the slice decodes the full text there", this is the
    statement that slice execution refines full execution
    while it stays in the slice. The instantiation for a
    concrete ELF slice is exercised (trace pcs, kernel decide
    prefix), not proved for all inputs. -/
theorem runFuel_congr {p q : Prog} (P : State → Prop)
    (htext : p.textOffset = q.textOffset)
    (himage : p.imageLen = q.imageLen)
    (hlen : p.textLen = q.textLen)
    (hagree : ∀ s, P s →
      p.insnAt s.pc = q.insnAt s.pc
        ∧ p.syscallAt s.pc = q.syscallAt s.pc)
    (hpres : ∀ s, P s → ∀ s',
      step p s = .running s' → P s') :
    ∀ (n : Nat) (s : State), P s →
      runFuel p n s = runFuel q n s := by
  intro n
  induction n with
  | zero => intro s _; rfl
  | succ n ih =>
      intro s hs
      have hstep : step p s = step q s :=
        step_congr (hagree s hs).1 (hagree s hs).2
          htext himage hlen
      show (match step p s with
            | .running s' => runFuel p n s'
            | o => o)
          = (match step q s with
            | .running s' => runFuel q n s'
            | o => o)
      rw [hstep]
      cases hq : step q s with
      | running s' =>
          exact ih s' (hpres s hs s' (by rw [hstep]; exact hq))
      | halted r0 s' => rfl
      | fault f s' => rfl

/-- The pc trace of a fuel-bounded execution, in the
    interpreter's trace format: the pc of every executed
    instruction, stopping early at a halt or fault. -/
def traceFuel (prog : Prog) : Nat → State → List Nat
  | 0, _ => []
  | n + 1, s =>
      s.pc :: match step prog s with
        | .running s' => traceFuel prog n s'
        | _ => []

theorem traceFuel_length_le (prog : Prog) :
    ∀ (n : Nat) (s : State),
      (traceFuel prog n s).length ≤ n := by
  intro n
  induction n with
  | zero => intro s; simp [traceFuel]
  | succ n ih =>
      intro s
      show (s.pc :: match step prog s with
          | .running s' => traceFuel prog n s'
          | _ => []).length ≤ n + 1
      cases hstep : step prog s with
      | running s' =>
          simp only [List.length_cons]
          have := ih s'
          omega
      | halted r0 s' => simp
      | fault f s' => simp

/-- The generated trace replays to exactly the fuel-bounded
    outcome: `traceFuel` and `replayTrace` agree, so a pc
    trace the replay checker accepts (the interpreter's trace
    format) and the trace this semantics generates are the
    same object, not two conventions. -/
theorem traceFuel_succ (prog : Prog) (n : Nat) (s : State) :
    traceFuel prog (n + 1) s
      = s.pc :: match step prog s with
          | .running s' => traceFuel prog n s'
          | _ => [] := rfl

theorem replayTrace_traceFuel (prog : Prog) :
    ∀ (n : Nat) (s : State),
      replayTrace prog s (traceFuel prog n s)
        = some (runFuel prog n s) := by
  intro n
  induction n with
  | zero => intro s; rfl
  | succ n ih =>
      intro s
      rw [traceFuel_succ]
      cases hstep : step prog s with
      | halted r0 s' =>
          have hrun : runFuel prog (n + 1) s
              = .halted r0 s' := by
            show (match step prog s with
                | .running s'' => runFuel prog n s''
                | o => o) = _
            rw [hstep]
          rw [hrun]
          simp [replayTrace, hstep]
      | fault f s' =>
          have hrun : runFuel prog (n + 1) s
              = .fault f s' := by
            show (match step prog s with
                | .running s'' => runFuel prog n s''
                | o => o) = _
            rw [hstep]
          rw [hrun]
          simp [replayTrace, hstep]
      | running s' =>
          cases n with
          | zero =>
              have hrun : runFuel prog (0 + 1) s
                  = .running s' := by
                show (match step prog s with
                    | .running s'' => runFuel prog 0 s''
                    | o => o) = _
                rw [hstep]
                rfl
              rw [hrun]
              simp [replayTrace, hstep, traceFuel]
          | succ m =>
              obtain ⟨qs, htf⟩ :
                  ∃ qs, traceFuel prog (m + 1) s'
                    = s'.pc :: qs :=
                ⟨_, traceFuel_succ prog m s'⟩
              show replayTrace prog s
                  (s.pc :: traceFuel prog (m + 1) s') = _
              rw [htf]
              simp only [replayTrace]
              show (match step prog s with
                  | .running s'' =>
                      replayTrace prog s'' (s'.pc :: qs)
                  | _ => none) = _
              rw [hstep]
              have hrun : runFuel prog (m + 1 + 1) s
                  = runFuel prog (m + 1) s' := by
                show (match step prog s with
                    | .running s'' =>
                        runFuel prog (m + 1) s''
                    | o => o) = _
                rw [hstep]
              rw [hrun]
              have := ih s'
              rw [htf] at this
              exact this

/-- Byte `off` of a little-endian packed byte string held as
    one natural number. Packing is a representation choice
    for kernel checking over a whole .text / image / input:
    a list literal of that size exhausts elaborator recursion,
    a hex natural does not, and shift-extract is exact. The
    theorems below state what the representation means; that
    a concrete packed literal is the pinned ELF's bytes is
    cross-checked by the decode census and trace agreement
    the receipt kernel-decides from the same literal, plus
    the Python-side hash pin. -/
def packedByte (packed off : Nat) : Nat :=
  (packed >>> (8 * off)) % 256

/-- The 8-byte slot at `pc` of packed .text. -/
def packedSlot (packed pc : Nat) : List Nat :=
  toBytes 8 ((packed >>> (64 * pc)) % 2 ^ 64)

theorem packedSlot_length (packed pc : Nat) :
    (packedSlot packed pc).length = 8 :=
  toBytes_length 8 _

/-- A program over a whole packed .text: `slotCount` slots
    from pc 0, syscall table by absolute pc. Outside the
    text there is no instruction, so execution faults
    `pcOutOfText` rather than continuing. This is the
    whole-text counterpart of `progOfSlice` (which starts at
    a base pc); the entrypoint is a state pc, not a base. -/
def progOfPacked (packed slotCount : Nat)
    (syscalls : List (Nat × Syscall))
    (textOffset imageLen textLen : Nat) : Prog where
  insnAt := fun pc =>
    if pc < slotCount then
      some (decodeSlot (packedSlot packed pc)
        (packedSlot packed (pc + 1)))
    else none
  syscallAt := fun pc => syscalls.lookup pc
  textOffset := textOffset
  imageLen := imageLen
  textLen := textLen

theorem progOfPacked_insnAt {packed slotCount pc : Nat}
    (syscalls : List (Nat × Syscall))
    (textOffset imageLen textLen : Nat) (h : pc < slotCount) :
    (progOfPacked packed slotCount syscalls textOffset
        imageLen textLen).insnAt pc
      = some (decodeSlot (packedSlot packed pc)
          (packedSlot packed (pc + 1))) := by
  simp [progOfPacked, h]

theorem progOfPacked_insnAt_none {packed slotCount pc : Nat}
    (syscalls : List (Nat × Syscall))
    (textOffset imageLen textLen : Nat)
    (h : slotCount ≤ pc) :
    (progOfPacked packed slotCount syscalls textOffset
        imageLen textLen).insnAt pc = none := by
  simp [progOfPacked, Nat.not_lt.mpr h]

theorem progOfPacked_syscallAt (packed slotCount : Nat)
    (syscalls : List (Nat × Syscall))
    (textOffset imageLen textLen pc : Nat) :
    (progOfPacked packed slotCount syscalls textOffset
        imageLen textLen).syscallAt pc
      = syscalls.lookup pc := rfl

/-- Decode packed .text at instruction starts from `pc`,
    fuel-bounded; an lddw consumes its second slot. The
    packed counterpart of `decodeSlots`. -/
def decodePackedFuel (packed slotCount : Nat) :
    Nat → Nat → List Insn
  | 0, _ => []
  | n + 1, pc =>
      if pc < slotCount then
        decodeSlot (packedSlot packed pc)
            (packedSlot packed (pc + 1))
          :: decodePackedFuel packed slotCount n
              (pc + if byteAt (packedSlot packed pc) 0
                      = 0x18 then 2 else 1)
      else []

def decodePacked (packed slotCount : Nat) : List Insn :=
  decodePackedFuel packed slotCount slotCount 0

/-- Whole-text checker: every instruction start in the
    packed text decodes inside the modelled subset. -/
def allSupportedPacked (packed slotCount : Nat) : Bool :=
  (decodePacked packed slotCount).all isSupported

theorem allSupportedPacked_sound {packed slotCount : Nat}
    (h : allSupportedPacked packed slotCount = true)
    {insn : Insn} (hmem : insn ∈ decodePacked packed slotCount) :
    isSupported insn = true := by
  unfold allSupportedPacked at h
  rw [List.all_eq_true] at h
  exact h insn hmem

theorem decodePackedFuel_length_le (packed slotCount : Nat) :
    ∀ (n pc : Nat),
      (decodePackedFuel packed slotCount n pc).length ≤ n := by
  intro n
  induction n with
  | zero => intro pc; simp [decodePackedFuel]
  | succ n ih =>
      intro pc
      show (if pc < slotCount then
            decodeSlot (packedSlot packed pc)
                (packedSlot packed (pc + 1))
              :: decodePackedFuel packed slotCount n _
            else []).length ≤ n + 1
      split
      · simp only [List.length_cons]
        have := ih (pc + if byteAt (packedSlot packed pc) 0
            = 0x18 then 2 else 1)
        omega
      · simp

/-- Instruction-kind code for a decode census: 0 alu,
    1 jump, 2 load, 3 storeImm, 4 storeReg, 5 lddw,
    6 callImm, 7 callx, 8 exit, 9 unsupported. -/
def insnKind : Insn → Nat
  | .alu _ _ _ _ _ _ => 0
  | .jump _ _ _ _ _ _ => 1
  | .load _ _ _ _ => 2
  | .storeImm _ _ _ _ => 3
  | .storeReg _ _ _ _ => 4
  | .lddw _ _ => 5
  | .callImm _ => 6
  | .callx _ => 7
  | .exit => 8
  | .unsupported _ => 9

def kindCounts (insns : List Insn) : List Nat :=
  (List.range 10).map fun k =>
    (insns.filter fun insn => insnKind insn = k).length

theorem kindCounts_length (insns : List Insn) :
    (kindCounts insns).length = 10 := by
  simp [kindCounts]

/-- One-pass whole-text census: all-supported flag, decoded
    length and kind counts from a single decode walk, so a
    kernel check decides the three facts together. -/
def packedCensus (packed slotCount : Nat) :
    Bool × Nat × List Nat :=
  let insns := decodePacked packed slotCount
  (insns.all isSupported, insns.length, kindCounts insns)

theorem packedCensus_fst (packed slotCount : Nat) :
    (packedCensus packed slotCount).1
      = allSupportedPacked packed slotCount := rfl

theorem packedCensus_length (packed slotCount : Nat) :
    (packedCensus packed slotCount).2.1
      = (decodePacked packed slotCount).length := rfl

theorem packedCensus_kinds (packed slotCount : Nat) :
    (packedCensus packed slotCount).2.2
      = kindCounts (decodePacked packed slotCount) := rfl

/-- Initial memory from packed image and input bytes: image
    at `programBase`, input at `inputBase`, zero elsewhere
    (stack and heap start zeroed, as in the interpreter). -/
def packedMem (image input imageLen inputLen : Nat) :
    Nat → Nat :=
  fun a =>
    if programBase ≤ a ∧ a < programBase + imageLen then
      packedByte image (a - programBase)
    else if inputBase ≤ a ∧ a < inputBase + inputLen then
      packedByte input (a - inputBase)
    else 0

theorem packedMem_image {image input imageLen inputLen a : Nat}
    (h1 : programBase ≤ a) (h2 : a < programBase + imageLen) :
    packedMem image input imageLen inputLen a
      = packedByte image (a - programBase) := by
  simp [packedMem, h1, h2]

theorem packedMem_input {image input imageLen inputLen a : Nat}
    (himg : ¬ (programBase ≤ a ∧ a < programBase + imageLen))
    (h1 : inputBase ≤ a) (h2 : a < inputBase + inputLen) :
    packedMem image input imageLen inputLen a
      = packedByte input (a - inputBase) := by
  simp [packedMem, himg, h1, h2]

theorem packedMem_zero {image input imageLen inputLen a : Nat}
    (himg : ¬ (programBase ≤ a ∧ a < programBase + imageLen))
    (hin : ¬ (inputBase ≤ a ∧ a < inputBase + inputLen)) :
    packedMem image input imageLen inputLen a = 0 := by
  simp [packedMem, himg, hin]

-- Kernel-checked step examples over the executed subset. Each
-- projects the outcome to a register or pc so the kernel can
-- decide it; they pin the semantics to the interpreter's
-- encoding on the shapes Memo executes.

private def demoProg (insns : List Insn) : Prog where
  insnAt := fun pc => insns[pc]?
  syscallAt := fun _ => none
  textOffset := 0
  imageLen := 4096
  textLen := 4096

private def demoState : State :=
  initState 4096 64 (fun _ => 0)

private def outcomeReg (o : Outcome) (i : Nat) : Nat :=
  match o with
  | .running s => s.regs i
  | .halted _ s => s.regs i
  | .fault _ _ => 888888

private def outcomePc (o : Outcome) : Nat :=
  match o with
  | .running s => s.pc
  | _ => 777777

-- mov64 r0, 41; add64 r0, 1; exit  -- halts with 42
example :
    outcomeReg (runFuel (demoProg
      [.alu true 11 0 0 41 false,
       .alu true 0 0 0 1 false,
       .exit]) 3 demoState) 0 = 42 := by decide

-- jeq r0, 0, +1 skips the mov; exit halts with 0
example :
    outcomeReg (runFuel (demoProg
      [.jump 1 0 0 0 1 false,
       .alu true 11 0 0 9 false,
       .exit]) 3 demoState) 0 = 0 := by decide

-- lddw r0, 0x100000000 lands in one step, pc advances by 2
example :
    outcomePc (step (demoProg
      [.lddw 0 0x100000000, .exit]) demoState) = 2 := by decide

-- stxdw [r10-8], r1; ldxdw r0, [r10-8]; exit: input base
-- round-trips through stack memory
example :
    outcomeReg (runFuel (demoProg
      [.storeReg 8 10 1 (-8),
       .load 8 0 10 (-8),
       .exit]) 3 demoState) 0 = inputBase := by decide

-- internal call + exit returns to the next pc with r6 restored
example :
    outcomeReg (runFuel (demoProg
      [.alu true 11 6 0 7 false,
       .callImm 2,
       .exit,
       .alu true 11 6 0 9 false,
       .exit]) 5 demoState) 6 = 7 := by decide

-- decode pins: add64 imm, jeq imm, ldxdw, stxdw, call, exit
example : decode 0x07 1 0 0 5 0
    = .alu true 0 1 0 5 false := by decide
example : decode 0x15 1 0 3 0 0
    = .jump 1 1 0 0 3 false := by decide
example : decode 0x79 1 2 (-8) 0 0
    = .load 8 1 2 (-8) := by decide
example : decode 0x7B 10 1 (-8) 0 0
    = .storeReg 8 10 1 (-8) := by decide
example : decode 0x85 0 0 0 (-12) 0
    = .callImm (-12) := by decide
example : decode 0x95 0 0 0 0 0 = .exit := by decide
example : decode 0xD4 1 0 0 32 0
    = .unsupported 0xD4 := by decide

end MeridianSbpf
