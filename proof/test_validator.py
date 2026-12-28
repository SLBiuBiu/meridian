"""Local validator execution leg. Original.

Boots a local validator, deploys the checked-in settlement ELF
with the upgradeable loader (buffer/write/deploy instructions
directly, no CLI), executes createAccount/open/settle (plus an
over-cap refusal) as signed transactions, then reads the program
and programdata accounts back over RPC and ties the deployed ELF
hash and upgrade authority to the checked-in ELF and the
throwaway deployer key. Then the lifecycle leg upgrades the
program to a same-length variant ELF (one log-string byte,
standing in for a new build), executes the upgraded bytes,
rotates the upgrade authority (SetAuthorityChecked), and sets
it to none; the first receipt's ELF and authority pins must
read stale after the upgrade and the rotation, and the program
ends immutable. Before the upgrade, wrong-authority upgrade /
set-authority, an unsigned checked rotation, and a buffer
written under another authority are all refused with bytes,
authority, and the first receipt unchanged. ExtendProgram and
Close (ProgramData and buffer, plus a wrong-authority close
refusal) run on a throwaway program. Per-transaction slot,
fee, compute units, and log tail are captured from
getTransaction where the backend provides them.

Then the pinned real Memo ELF leg: the exact deployed bytes
pinned by proof/receipts/memo-v2-2026-12-23.json (checked in
as proof/fixtures/memo-v2.so, sha256 asserted against
memo_bridge.MEMO_ELF_SHA256 before use) are preloaded at the
canonical Memo program id and executed as signed transactions
-- valid signer, multibyte UTF-8, overlong and surrogate
rejections, unsigned account, unsigned second account, and
zero accounts valid/invalid -- with each outcome and error
kind compared against the Lean model's Python mirror
(memo_bridge.memo_model_full). The program account is read
back over RPC, tied to the pin, and a receipt issued against
the local validator for the canonical id must verify fresh.
Preload, not loader deploy, stated plainly: the Memo ELF is
sBPF v0 under the immutable loader, and the current
upgradeable loader refuses pre-v3 deploys, so the bytes enter
genesis state directly (Agave --bpf-program; Surfpool
surfnet_setAccount cheatcode, owner BPFLoader2, executable).
That exercises validator execution of the real bytes and the
receipt read path at the canonical id; it does not exercise
deploying them, and says nothing about mainnet beyond the
hash pin the fixture is checked against.

Then three more pinned real ELFs, preloaded the same way at
their canonical ids: SPL Token (proof/fixtures/spl-token.so,
pin from proof/receipts/spl-token-2026-12-23.json) and SPL
Token-2022 (proof/fixtures/spl-token-2022.so, pin from
proof/receipts/spl-token-2022-2026-12-26-behavior.json),
each driven through the 25-case behavior model
(proof/behavior.py: initialize mint/accounts, mint,
transfer, delegate, burn, freeze/thaw, authority rotation,
close, plus the refusal cases), with the exact mint/src/dst
account bytes read back over RPC after every case and
compared to the model -- the behavior legs previously ran
only in LiteSVM, this runs them on the validator. The
Token-2022 leg adds one extension sequence the base model
cannot express: a 202-byte mint carrying a MintCloseAuthority
TLV entry, initialized before the mint, refused on
re-initialization, rotated only by its current authority,
and finally closed by the rotated authority at zero supply
(wrong-authority rotation and close refused, exact account
bytes compared after every case, lamports read back on
close). And the Associated Token Account program
(proof/fixtures/associated-token.so, pin from
proof/receipts/associated-token-2026-12-24.json) creating
the canonical ATA for each token program's mint, which CPIs
into that token program (including its return-data
account-size answer) and the System program; the invoke
depths, inner instructions, and return-data lines are
parsed from getTransaction as CPI evidence. A second plain
Create is refused, CreateIdempotent succeeds as a no-op,
and the ATA bytes are checked against the token account
layout. And the Address Lookup Table program
(proof/fixtures/address-lookup-table.so, pin from
proof/receipts/address-lookup-table-2026-12-26.json)
driven through a 27-case model of its own: create at the
canonical PDA (wrong-bump and future-slot creates refused,
re-create a no-op, create authority need not sign),
extend (wrong/unsigned authority, empty batch, and a
missing payer account refused; a duplicate address is
appended verbatim, not deduplicated), freeze (authority
bytes zeroed; every later instruction refused Immutable),
and deactivate (extend/freeze/re-deactivate and an
immediate close refused). The exact table bytes, owner,
and rent lamports are read back over RPC after every
case; the slot-stamped fields (last-extended slot,
deactivation slot) are modeled from the transaction's
own slot in getTransaction, so the byte comparison stays
exact. Every preloaded program gets the RPC hash tie and
a fresh local receipt, like Memo. Exact limits: all five
ELFs are sBPF v0 and enter by genesis preload, not loader
deploy; on mainnet SPL Token and Address Lookup Table
sit under the upgradeable loader with no authority and
Token-2022 under the upgradeable loader with a live
authority, while the preload wraps them in the immutable
loader (Surfpool) or a genesis upgradeable account whose
authority is the system program (Agave) -- the bytes
executed are the pinned bytes, the loader wrapping and
the local authority read are not mainnet's, and nothing
here says the mainnet authority cannot replace the
Token-2022 bytes. The sampled cases are a fixed sample,
not a proof over all inputs; Token-2022 extensions other
than MintCloseAuthority (and the ImmutableOwner entry
the ATA program itself adds to a Token-2022 ATA, making
it 170 bytes for an extension-free mint) and ATAs for
mints carrying extensions are not exercised there. This
is not an audit.

Then the RecoverNested legs, against the same pinned
Associated Token bytes and each pinned token program in
turn (SPL Token, then Token-2022): a wallet's ATA for
one mint is itself the owner of a second ATA for another
mint, funded with tokens that no key can move directly,
because the nested account's owner is a PDA. Four
single-fault RecoverNested attempts (wrong wallet, wrong
destination, wrong owner mint, wrong nested mint) are
refused with every account's bytes and lamports
unchanged, as is the correct instruction without the
wallet's signature; signed by the wallet, it then
recovers the full nested balance into the wallet's
pre-created ATA for the nested mint and closes the
nested account, its rent landing in the wallet. The
fee payer is a separate key, and the ATA program signs
the token transfer and close CPIs with the owner ATA's
PDA seeds. Each leg also names the other token program
in an otherwise correct instruction, which is refused
unchanged: the token program is a derivation seed, so
the three ATA addresses do not derive under it. The
Token-2022 accounts are 170 bytes, the ImmutableOwner
tail the ATA program initializes modeled exactly, like
the ATA leg above. Both mints in each of those legs are
extension-free; a destination the recovery itself
creates and a zero-balance nested account are not
exercised.

Then the RecoverNested extension leg: the same nested
shape under Token-2022, but both mints carry a
TransferFeeConfig extension (278-byte mints, fee
authority a separate throwaway key that never signs,
no permanent delegate, so RecoverNested is still the
only sampled way out of the nested account). All three
ATAs are 182 bytes (ImmutableOwner and TransferFeeAmount
tails modeled exactly). The six single-fault refusals
leave every watched account -- both mints included --
unchanged; the signed recovery then moves the full
nested balance through the ATA program's transfer CPI,
the transfer fee is withheld in the destination's
TransferFeeAmount tail (basis points rounded up, under
the maximum-fee cap), the destination keeps its
pre-existing balance under the recovered amount minus
the fee, the nested account closes with nothing
withheld in it, and its rent lands in the wallet.
Withdrawing or harvesting the withheld fee, a
destination the recovery itself creates, a
zero-balance nested account, and extensions other than
TransferFeeConfig are not exercised there.

Then the RecoverNested destination legs, against each
pinned token program in turn, sampling the destination
and zero-balance shapes the legs above leave out, five
scenarios per leg on fresh wallets sharing two
extension-free mints: a funded nested account whose
destination ATA does not exist, one whose destination
address holds lamports but no token account, one whose
destination is pre-created at zero balance, a
zero-balance nested account with no destination, and a
zero-balance nested account recovering into a
destination holding a balance. The pinned bytes do not
create the destination: with no destination account
the recovery is refused unchanged -- the transfer CPI
is attempted even at zero nested balance -- and only
after the caller creates the destination ATA does the
same recovery succeed, into the zero-balance account.
A zero-balance recovery still runs both CPIs (a zero
transfer, then the close), leaves the destination's
balance exactly as it was, and moves the nested rent
to the wallet; recovering again after the close is
refused unchanged. Every refusal leaves the nested,
destination, and owner ATAs, both mints, and the
wallet byte- and lamport-identical, exact modeled
bytes after every case. Extension mints in these
shapes are not exercised there.

Then the multisig authority legs, against each pinned
token program in turn (SPL Token, then Token-2022): a
2-of-3 multisig account (355 bytes, modeled exactly)
owns the source token account, and TransferChecked
moves funds only when two distinct members sign. A
zero threshold and a re-initialization are refused, as
are transfers signed by one member, by one member plus
a nonmember, by one member with a second member listed
but unsigned, by one member listed twice, and under a
wrong authority account with two members signing; two
different member pairs then transfer two different
amounts onto a pre-existing destination balance. A
second multisig makes the threshold check exact: a
4-of-3 multisig initializes successfully -- the pinned
bytes do not refuse a threshold above the member
count -- and its funded source then cannot move even
with all three members signing, nor with one member
listed twice to pad the signer list to four entries.
Every refusal leaves both multisigs, both sources, and
the destination bytes and lamports unchanged, exact
modeled bytes after every case. InitializeMultisig2
only in this leg: the rent-sysvar InitializeMultisig
form and other member counts are the initialization
shapes leg below, and mints carrying extensions are
not exercised.

Then the multisig mint/freeze authority legs, against
each pinned token program in turn: one 2-of-3 multisig
is both the mint authority and the freeze authority of
an extension-free mint, and the threshold is checked
on MintTo, FreezeAccount, ThawAccount, and a
SetAuthority rotation of the mint authority to a
single key. One member, a member plus a nonmember,
and one member listed twice cannot mint; two
different member pairs mint two amounts. One member
cannot freeze or thaw; two members freeze, the
holder's transfer out of the frozen account is
refused, and two members thaw. One member cannot
rotate the mint authority; two members rotate it,
after which the former multisig cannot mint even
with two members signing and the new single authority
mints. The freeze authority is still the multisig
after that rotation: two members freeze and thaw
again. Every refusal leaves the multisig, mint,
source, and destination bytes and lamports
unchanged, exact modeled bytes after every case.
Rotating the freeze authority, clearing either
authority, and mints carrying extensions are not
exercised.

Then the multisig delegate/close authority legs,
against each pinned token program in turn: a holder
approves one 2-of-3 multisig as delegate over a
funded source, and TransferChecked under that
delegate needs two distinct members and cannot
exceed the remaining delegated amount; the holder
revokes the delegate, after which two members
cannot move funds as delegate. The holder drains
the source, sets the multisig as its close
authority, and then neither the holder alone nor
one member, a member plus a nonmember, or one
member listed twice can close the empty account.
Two members rotate the close authority to a single
key, after which the former multisig cannot close
even with two members signing and the new authority
closes it, its rent landing in a separate
destination. Every refusal leaves the multisig,
mint, source, destination, and rent destination
bytes and lamports unchanged, exact modeled bytes
and lamports after every case. ApproveChecked,
Burn under a multisig delegate, clearing the close
authority, and mints carrying extensions are not
exercised.

Then the multisig-owner approve/revoke legs, against
each pinned token program in turn: a 2-of-3 multisig
owns the source and approves a single-key delegate,
so Approve and Revoke are themselves the
threshold-checked instructions -- one member, a
member plus a nonmember, and one member listed twice
are refused on each, two distinct members succeed.
The delegate spends alone within the approved amount
and cannot exceed it; a second Approve replaces the
remaining delegated amount rather than adding to it,
which an over-amount delegate transfer then proves;
after Revoke the delegate cannot move funds until
two members approve it again, and spending that full
re-approved amount clears the delegate with no
Revoke. Two members then transfer the remainder as
owner, one member cannot. Every refusal leaves the
multisig, mint, source, and destination bytes and
lamports unchanged, exact modeled bytes and lamports
after every case. ApproveChecked, Burn by the
delegate, approving a different delegate over a set
one, and mints carrying extensions are not
exercised.

Then the multisig set-authority variants legs,
against each pinned token program in turn: one
2-of-3 multisig starts as mint authority, freeze
authority, and source account owner, and the
SetAuthority variants the earlier legs did not
sample are threshold-checked -- rotating the freeze
authority (type 1) to a single key (one member, a
member plus a nonmember, and one member listed
twice refused first), after which the former
multisig cannot freeze and the new key freezes and
thaws; rotating the account owner (type 2) is
refused while the source is frozen even with two
members. Two members set a close authority (type
3), which the owner multisig then cannot clear --
only the close authority itself clears it. Two
members rotate the account owner to a single key,
after which the former multisig cannot transfer
and the new owner can. Two members clear the mint
authority (type 0 to none); the former multisig
can then neither mint nor set a new mint
authority, so the supply is fixed. The freeze
authority rotates back to the multisig by the
single key and two members clear it too;
afterwards the multisig can neither freeze nor set
a new freeze authority. Every refusal leaves the
multisig, mint, source, and destination bytes and
lamports unchanged, exact modeled bytes and
lamports after every case, including the stale
pubkey bytes a cleared COption slot leaves behind
(SPL Token leaves them, Token-2022 zeroes them).
Clearing the account owner, Token-2022 extension
authorities (types 4 and up), and mints carrying
extensions are not exercised.

Then the multisig checked/burn legs, against each
pinned token program in turn: one 2-of-3 multisig
is mint authority, freeze authority, and source
owner, and the checked variants and burns the
earlier legs did not sample are threshold-checked
-- MintToChecked, ApproveChecked, Burn, and
BurnChecked. One member, a member plus a
nonmember, and one member listed twice cannot
mint checked; two members with the wrong decimals
cannot either, and two members with the mint's
decimals mint. ApproveChecked is refused the same
three ways (one member, duplicate member, wrong
decimals under two members) before two members
approve a single-key delegate. The delegate
cannot burn past the delegated amount, burns
part of it unchecked, cannot burn checked with
the wrong decimals, and burning the remaining
delegated amount checked clears the delegate,
after which it cannot burn at all. Burn and
BurnChecked under the multisig owner are refused
below threshold and, checked, with the wrong
decimals or past the balance; two members burn
both ways, supply falling with the source. Two
members freeze the source, and MintToChecked
into it and BurnChecked out of it are refused
while frozen; after thaw, two other members
mint checked again. Every refusal leaves the
multisig, mint, source, and destination bytes and
lamports unchanged, exact modeled bytes and
lamports after every case, including the stale
delegate slot bytes after the delegate clears
(SPL Token leaves them, Token-2022 zeroes them).
Burn under a multisig delegate, approving a
different delegate over a set one, and mints
carrying extensions are not exercised there.

Then the multisig delegate burn / replacement
legs, against each pinned token program in turn:
the holder owns the funded source, approves a
single-key delegate which burns part of its
amount, then approves a 2-of-3 multisig as a
different delegate over the set one -- the
replacement amount replaces, not adds to, the
remaining delegated amount, and the former
delegate can then neither burn nor transfer.
Burn and BurnChecked under the multisig delegate
are refused below threshold (one member, a member
plus a nonmember, one member listed twice), past
the delegated amount, and, checked, with the
wrong decimals; two different member pairs burn
both ways, supply falling with the source. The
holder freezes the source and both burn forms
are refused under two members; after thaw,
burning the full remaining delegated amount
clears the multisig delegate, two members then
cannot burn as delegate, and a re-approved
multisig delegate clears again on a full checked
burn. Every refusal leaves the multisig, mint,
source, and destination bytes and lamports
unchanged, exact modeled bytes and lamports
after every case, including the stale delegate
slot bytes after the delegate clears (SPL Token
leaves them, Token-2022 zeroes them). The
ApproveChecked form of delegate replacement, a
multisig owner approving a different delegate
over a set one, and mints carrying extensions
are not exercised.

Then the multisig native (wrapped SOL) legs, against
each pinned token program in turn -- the one leg where
the two programs do not agree, pinned as observed. A
2-of-3 multisig owns a source account initialized
against the native mint and the holder owns the native
destination, each created holding rent plus a balance
above it. The pinned SPL Token bytes set is_native to
the rent reserve and the amount to the lamports above
it; the holder's lamport top-up moves the amount only
once SyncNative, listing no signer accounts, credits
it; plain Transfer (the unchecked form, no mint
account listed) needs two distinct members, refuses
past the synced balance, and moves lamports with the
amount; and CloseAccount under two members closes the
source with its balance still in it, the whole lamport
balance landing in the rent destination. The pinned
Token-2022 bytes refuse InitializeAccount3 against
the native mint with IncorrectProgramId, so its source
and destination never initialize: the top-ups land as
bare lamports and SyncNative, plain Transfer, and
CloseAccount are refused UninitializedAccount however
many members sign. SyncNative on a non-native account
is refused by both. Every refusal leaves the multisig,
mint, source, destination, non-native account, holder,
and rent destination bytes and lamports unchanged,
exact modeled bytes and lamports after every case.
The native mint account is not preloaded locally; a
close authority over a native account, TransferChecked
of a native balance, and mints carrying extensions are
not exercised.

Then the multisig initialization shapes legs, against
each pinned token program in turn: the legacy
rent-sysvar InitializeMultisig form (data [2, m]) the
earlier legs never sampled initializes
byte-identically to InitializeMultisig2, refuses a
non-rent account in the rent slot, moves only at two
members, and refuses re-initialization through the
legacy form. Member counts at the edges: 1-of-1
refuses a nonmember and moves under its member,
3-of-3 refuses two and moves under three, 6-of-11 at
the 11-slot cap refuses five and moves under the
other six, and zero and twelve members are refused
in both forms, as are a 165-byte wrong-length
account and a 355-byte account owned by the system
program. Duplicate member slots initialize verbatim
and the threshold counts slots, not distinct keys:
at m=2 with slots [a, a, b] the key a alone, listed
once and signing once, moves funds while b alone is
refused, and at m=3 a alone is refused while a plus
b succeeds -- a duplicated member is not a
distinct-signer multisig at the stated threshold, in
either pinned program. Every refusal leaves the
mint, destination, every multisig account, and every
source bytes and lamports unchanged, exact modeled
bytes and lamports after every case. An 11-of-11
transfer is not sampled (eleven member signatures
plus the separate fee payer exceed the 1232-byte
transaction limit) and mints carrying extensions
are not exercised.

Then the multisig account-initialization forms legs,
against each pinned token program in turn: the three
token-account initialization forms naming a 2-of-3
multisig owner -- the rent-sysvar InitializeAccount
(data [1], owner as an account) and InitializeAccount2
(data [16] plus the owner) the earlier legs never
sampled, and InitializeAccount3 (data [18] plus the
owner) their setup used -- initialize byte-identically
with no member signing, both rent-sysvar forms refuse
a non-rent account in the rent slot, and each source
then moves only at threshold. An account naming a
still-uninitialized multisig initializes and accepts
minted funds, cannot move while the multisig is
uninitialized, and moves under two members once it
initializes. InitializeImmutableOwner (data [22])
diverges: Token-2022 refuses it on a 165-byte account,
accepts it on a 170-byte account before
initialization (the ImmutableOwner TLV tail modeled
exactly), and then refuses a two-member owner
rotation while two-member transfers succeed; SPL
Token accepts it on a 165-byte account and writes
nothing, so that owner still rotates under two
members and the new single owner moves the funds,
while its 170-byte account is refused at every step
and never initializes. Both refuse
InitializeImmutableOwner after initialization,
initialization against an uninitialized mint, an
82-byte wrong-length account, and a system-owned
account, and both accept an account holding lamports
above rent with the excess left as lamports. Every
refusal -- and the SPL immutable-owner no-op --
leaves every watched account's bytes and lamports
unchanged, exact modeled bytes and lamports after
every case. An account created below rent exemption
(the runtime refuses the create itself on this
backend) and mints carrying extensions are not
exercised.

Then the multisig mint-initialization forms legs,
against each pinned token program in turn: the two
mint-initialization forms naming a 2-of-3 multisig
as mint and freeze authority -- the rent-sysvar
InitializeMint (data [0] plus decimals and the
authorities) the earlier legs never sampled, and
InitializeMint2 (data [20] plus the same) their
setup used -- initialize byte-identically with no
member signing, the rent-sysvar form refuses a
non-rent account in the rent slot,
re-initialization through either form is refused,
and minting and freeze/thaw on the legacy-form mint
move only at threshold. A mint initialized with no
freeze authority mints at threshold but cannot be
frozen even by two members. The decimals byte is
stored verbatim at both edges, 0 and 255, and is
live: MintToChecked against the 255-decimals mint
is refused with decimals 6 and mints at threshold
with decimals 255. A mint naming a
still-uninitialized multisig as both authorities
initializes and its token account initializes, but
minting and freezing are refused while the
multisig is uninitialized and minting succeeds at
threshold once it initializes. Both refuse a
165-byte wrong-length account and a system-owned
account (the system-owned error kind diverges, as
in the earlier initialization legs), and both
accept a mint holding lamports above rent with the
excess left as lamports. Every refusal leaves
every watched account's bytes and lamports
unchanged, exact modeled bytes and lamports after
every case. A mint created below rent exemption
(the runtime refuses the create itself on this
backend) and mints carrying extensions are not
exercised.

Then the multisig instruction-data-shape legs, against
each pinned token program in turn: empty data, unknown
tags, truncated amounts and authority pubkeys, an
invalid authority type and COption tag are refused by
both programs with every watched account unchanged,
while a trailing byte after exact instruction data is
ignored and executed by the SPL Token bytes on every
sampled instruction and refused by the Token-2022 bytes
only after the amount-carrying instructions, ignored
after the tag-only and authority ones.

Then the Token-2022 extension multisig leg: one 2-of-3
multisig is a 314-byte mint's transfer-fee config
authority, withdraw-withheld authority, and permanent
delegate (TransferFeeConfig and PermanentDelegate
initialized before the mint, re-initialization of either
refused). TransferChecked withholds the fee in the
destination's TransferFeeAmount tail -- the maximum fee
caps the first sampled transfer, the basis points price
the second -- plain Transfer is refused for naming no
mint, withdrawing the withheld fee to a fee destination
needs two distinct members (one member, a duplicate, a
member plus a nonmember, and a wrong authority refused),
and the permanent delegate transfers and burns out of
accounts it does not own only at threshold, the burn
leaving the withheld fee in place. The ATA created for
the extension mint carries TransferFeeAmount and
ImmutableOwner tails modeled byte for byte, withholds on
transfer into it, and refuses a second plain Create.
Every refusal leaves every watched account's bytes and
lamports unchanged, exact modeled bytes after every
case. SetTransferFee, harvesting to the mint,
withdrawing from the mint, rotating either extension
authority, and other extensions are not exercised.

Then the Token-2022 default-state multisig leg: one
2-of-3 multisig starts as a 319-byte mint's freeze
authority, transfer-fee config authority,
withdraw-withheld authority, and permanent delegate,
with a DefaultAccountState extension set to frozen
(TransferFeeConfig, PermanentDelegate, and
DefaultAccountState initialized before the mint,
re-initializing the default state refused). New plain
accounts and the ATA start frozen, refuse minting and
inbound transfers, and thaw only at two distinct
members (one member, a duplicate, a member plus a
nonmember, and a wrong authority refused). SetAuthority
rotates the fee config (type 4), withdraw (type 5),
and permanent delegate (type 8) authorities to new
keys only at threshold, with the same refusal shapes;
the former multisig is then refused as fee config
authority and as permanent delegate, while the rotated
permanent delegate transfers out of the source.
UpdateDefaultAccountState moves the default to
initialized only at threshold under the freeze
authority, and only an ATA created after it starts
initialized and accepts a transfer without a thaw.
Every refusal leaves every watched account's bytes and
lamports unchanged, exact modeled bytes after every
case. SetTransferFee, harvesting, withdrawing
withheld fees, rotating the freeze or mint authority,
clearing an extension authority to none, and other
extensions are not exercised.

Then the Token-2022 non-transferable/interest-bearing
multisig leg: one 226-byte mint carries both the
NonTransferable and InterestBearingConfig extensions
(both initialized before the mint, re-initializing
either refused), with one 2-of-3 multisig as the rate
authority. Plain accounts and the ATA carry the
NonTransferableAccount and ImmutableOwner tails modeled
byte for byte. Plain and checked transfers, a delegate
transfer after an approve, and reassigning the account
owner are refused, while minting, burning, and
revoking the delegate still work. UpdateRate moves
the rate only at two distinct members (one member, a
duplicate, a member plus a nonmember, and a wrong
authority refused), SetAuthority type 7 rotates the
rate authority to a new key only at threshold, the
former multisig is then refused, the new key updates
the rate and then clears the authority to none, after
which updating is refused. The interest timestamps are
read back from the mint and checked monotonic, the
pre-update average recomputed from them by the
time-weighted formula; every other byte and every
lamport is exact modeled state after every case,
refusals included. AmountToUiAmount display amounts,
a negative rate, and other extensions are not
exercised.

Then the Token-2022 metadata-pointer multisig leg: one
mint carries a MetadataPointer extension (initialized
before the mint, re-initializing refused) with one
2-of-3 multisig as pointer authority aiming at the
mint itself, and TokenMetadata initialized after the
mint under a single-key update authority (unsigned and
wrong mint authority refused, re-initializing refused).
Name, symbol, uri, and a custom key update and remove
under that authority, the mint growing and shrinking
with the strings while its lamports never move.
Updating the pointer (to an external address, to none,
and back to the mint) and rotating its authority
(SetAuthority type 12) move only at two distinct
members (one member, a duplicate, a member plus a
nonmember, and a wrong authority refused); the former
multisig is then refused, the new key updates the
pointer and clears its authority, and updating after
the clear is refused. The metadata update authority
rotates between single keys, and once it is rotated
to the multisig, two members signing beside the
unsigned multisig account are refused on both update
field and update authority: the pinned processor
requires that authority account itself to sign, so a
multisig cannot fill the TokenMetadata
update-authority role. Every refusal leaves every
watched account's bytes and lamports unchanged, exact
modeled bytes after every case. Emit, a multisig mint
authority initializing the metadata, and other
extensions are not exercised.

Then the Token-2022 memo-transfer / CPI-guard leg: one
176-byte destination account owned by a 2-of-3 multisig
carries MemoTransfer and CpiGuard one-byte bool TLVs,
and the 176-byte source carries CpiGuard. Required
incoming memos enable and disable only at two distinct
members (idempotently, trailing byte accepted, unknown
sub-discriminant refused); while on, checked, plain,
and delegate transfers in are refused without an
immediately preceding pinned Memo instruction (empty
and zero-account memos count, a following or separated
memo does not), MintTo in is not gated, and transfers
out need no memo. The CPI guard lock does not block
direct transfer in or out, approve, delegate transfer,
or burn, but refuses owner rotation while locked;
after disabling, rotation succeeds and only the new
owner re-locks, and the rotation clears the
delegate. Neither enable reallocates, so a
165-byte account and the 170-byte destination ATA
refuse both enables unchanged and the RecoverNested
CPI that follows cannot be memo-gated or guard-locked
at its destination in this shape; outgoing CPI
blocking, freeze/thaw/close under the lock, and other
extensions are not exercised. Every refusal leaves
every watched account's bytes and lamports unchanged,
exact modeled bytes after every case.

Then the Token-2022 group/member multisig leg: one
mint carries GroupPointer and TokenGroup, two member
mints carry GroupMemberPointer and TokenGroupMember,
and a third member mint carries only the pointer, with
one 2-of-3 multisig as every pointer authority. Under
a single-key group update authority, initializing a
member at the cap and lowering max_size below the
current size are refused, raising the cap admits the
second member (member numbers 1 and 2), and the group
authority rotates between single keys. Once it is
rotated to the multisig, one member, a duplicate, a
member plus a nonmember, and two distinct members
beside the unsigned multisig account are all refused
on initializing a member, updating max_size, and
rotating the authority: the pinned processor requires
that authority account itself to sign, so a multisig
cannot fill the TokenGroup update-authority role and
the group is then stuck with it. Updating each pointer
and rotating its authority (SetAuthority types 13 and
14) do move at two distinct members; the former
multisig is then refused, the new key updates the
pointer and clears its authority, and updating after
the clear is refused. The token-group interface has no
remove-member instruction, so members cannot be
removed and the group size only grows. Every refusal
leaves every watched account's bytes and lamports
unchanged, exact modeled bytes after every case. A
pointer to an account another program owns, a multisig
mint authority initializing the group or a member, and
other extensions are not exercised.

Then the lookup-table close/cap leg, against the same
pinned Address Lookup Table bytes: a second table is
extended in 30-address batches (the largest batch a
1232-byte transaction carries here) to 255 addresses, a
two-address batch crossing the cap is refused
InvalidInstructionData, one more address reaches exactly
256, and at the cap both a further address and an empty
batch are refused InvalidArgument -- the full-table
check precedes the empty-batch check. A third table is
created, extended, and deactivated at the very start of
the run, before the other legs, and closed in this leg
once its deactivation slot has left the 512-entry
SlotHashes sysvar (the cooldown counts blocks in that
sysvar, not slot-number distance: jumping the slot
without producing blocks does not close a table, which
is why no time-travel shortcut is used on either
backend). In a full run the other legs produce those
blocks while they run, so the leg waits only for any
remainder; in a filtered run that remainder is about
two minutes at Surfpool's 250ms slot time, longer at
Agave's. An
immediate close and a wrong-authority close after the
cooldown are refused unchanged; the authority's close
then removes the account and lands its exact rent
lamports in a fresh recipient, a second close is
refused InvalidAccountOwner, and re-creating the same
PDA with its now-stale recent slot is refused
InvalidInstructionData. Exact table bytes, owner, and
rent lamports are read back after every case, like the
27-case leg. The exact cooldown boundary block and
combined-invalid inputs are not sampled.

Leg filter: MERIDIAN_VALIDATOR_LEGS takes a comma list
of leg names (the run() result keys, plus "lifecycle"
for the settlement core) and runs only those legs, for
local iteration; unset runs every leg, and that full
cumulative run remains the ship gate in Agave CI. An
unknown leg name errors before a validator boots.

Then the versioned-transaction leg: a real Address Lookup
Table (the runtime's native program at its canonical id,
not a preloaded ELF) is created, extended, and frozen on
the local validator, its account bytes parsed and checked
after every step, and a v0 transaction then executes the
pinned SPL Token and Memo programs with the token source
and destination resolved as writable lookup entries and
the mint as a readonly one. Program ids and signers stay
static keys, as v0 sanitization requires; a lookup index
past the end of the table is refused before landing.
Wrong-authority extension and extension after freeze are
refused with the table bytes unchanged. Deactivation and
close of a v0-resolved table are not exercised here (the
close/cap leg above closes a table no v0 transaction
resolved through). One table, three addresses, one v0
transaction shape; not an audit.

Backends: Surfpool offline (default when present; LiteSVM-based
local validator replacement, RPC transactions processed
in-process, not Agave consensus) or Agave solana-test-validator.
In the VM this was built in, Agave could not take transactions:
>= 3.1 panics asserting io_uring, and UDP send is blocked so RPC
to TPU forwarding never lands; 3.0.14 boots and produces slots
but user transactions never land there either. The Agave path is
kept for machines without those blocks and is labelled as such
in the output; do not read a Surfpool run as Agave consensus.

Labels, plainly: local only, no mainnet state, no real funds,
throwaway keys. It proves the deploy/execute/read path a receipt
needs; it says nothing about any mainnet program.

Signing is a small pure-Python Ed25519 (RFC 8032) so the leg needs
no extra packages; it is checked against the RFC test vector in
tests/test_proof_test_validator.py. Throwaway keys only: do not
sign anything of value with this code.

Run: python3 proof/test_validator.py
Needs the Agave toolchain: MERIDIAN_SOLANA_BIN, PATH, or
~/workspace/solana-home/.local/share/solana/install/active_release/bin
or ~/.local/share/solana/install/active_release/bin.
"""
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import behavior
import chain
import compiled_program
import memo_bridge
import receipt as receipt_mod

HERE = Path(__file__).resolve().parent
SYSTEM_PROGRAM = "11111111111111111111111111111111"

# --- Ed25519 (RFC 8032), throwaway keys only -----------------------

_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q:
        x = x * _I % _Q
    if x % 2:
        x = _Q - x
    return x


_BY = 4 * pow(5, _Q - 2, _Q) % _Q
_B = (_xrecover(_BY), _BY)


def _edwards(p, q):
    x1, y1 = p
    x2, y2 = q
    denom = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    y3 = (y1 * y2 + x1 * x2) * denom % _Q
    return x3, y3


def _scalarmult(p, e):
    if e == 0:
        return 0, 1
    q = _scalarmult(p, e // 2)
    q = _edwards(q, q)
    if e & 1:
        q = _edwards(q, p)
    return q


def _encode_point(p):
    x, y = p
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8))
                 for i in range(32))


def _hint(m):
    h = hashlib.sha512(m).digest()
    return int.from_bytes(h, "little")


def ed25519_public_key(seed):
    h = hashlib.sha512(seed).digest()
    a = 2 ** 254 + sum(2 ** i * ((h[i // 8] >> (i % 8)) & 1)
                       for i in range(3, 254))
    return _encode_point(_scalarmult(_B, a))


def ed25519_sign(seed, msg):
    h = hashlib.sha512(seed).digest()
    a = 2 ** 254 + sum(2 ** i * ((h[i // 8] >> (i % 8)) & 1)
                       for i in range(3, 254))
    pub = _encode_point(_scalarmult(_B, a))
    r = _hint(h[32:] + msg) % _L
    r_point = _encode_point(_scalarmult(_B, r))
    s = (r + _hint(r_point + pub + msg) * a) % _L
    return r_point + s.to_bytes(32, "little")


class Keypair:
    def __init__(self, seed=None):
        self.seed = seed or secrets.token_bytes(32)
        self.pubkey = ed25519_public_key(self.seed)

    @property
    def address(self):
        return chain.b58encode(self.pubkey)

    def write_file(self, path):
        Path(path).write_text(json.dumps(
            list(self.seed + self.pubkey)))

    def sign(self, msg):
        return ed25519_sign(self.seed, msg)


# --- legacy transaction serialization ------------------------------

def _compact_u16(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def build_transaction(fee_payer, signers, instructions, blockhash):
    """instructions: [(program_id_bytes, [(pubkey_bytes, signer,
    writable)], data)]. Returns signed legacy tx bytes."""
    metas = {}

    def note(pubkey, signer, writable):
        old = metas.get(pubkey, (False, False))
        metas[pubkey] = (old[0] or signer, old[1] or writable)

    note(fee_payer.pubkey, True, True)
    for program_id, accounts, _ in instructions:
        note(program_id, False, False)
        for pubkey, signer, writable in accounts:
            note(pubkey, signer, writable)
    # Solana ordering: signer+writable, signer+readonly,
    # nonsigner+writable, nonsigner+readonly; fee payer first.
    def rank(item):
        pubkey, (signer, writable) = item
        return (0 if pubkey == fee_payer.pubkey else 1,
                0 if signer else 2, 0 if writable else 1)

    keys = [k for k, _ in sorted(metas.items(), key=rank)]
    index = {k: i for i, k in enumerate(keys)}
    num_signers = sum(1 for k in keys if metas[k][0])
    num_ro_signed = sum(1 for k in keys
                        if metas[k][0] and not metas[k][1])
    num_ro_unsigned = sum(1 for k in keys
                          if not metas[k][0] and not metas[k][1])
    msg = bytes([num_signers, num_ro_signed, num_ro_unsigned])
    msg += _compact_u16(len(keys)) + b"".join(keys) + blockhash
    msg += _compact_u16(len(instructions))
    for program_id, accounts, data in instructions:
        msg += bytes([index[program_id]])
        msg += _compact_u16(len(accounts))
        msg += bytes(index[a[0]] for a in accounts)
        msg += _compact_u16(len(data)) + data
    by_pubkey = {kp.pubkey: kp for kp in signers}
    sigs = [by_pubkey[k].sign(msg) for k in keys[:num_signers]]
    return _compact_u16(len(sigs)) + b"".join(sigs) + msg


def build_v0_transaction(fee_payer, signers, instructions,
                         lookups, blockhash):
    """Signed v0 transaction bytes. Pure.

    instructions use the build_transaction shape. lookups is
    [(table_pubkey, [(table_index, pubkey), ...] writable,
    [(table_index, pubkey), ...] readonly)]; the index is the
    entry's position in the on-chain table, the pubkey is
    what the caller expects to resolve there. Accounts named
    in a lookup are loaded addresses, appended after the
    static keys (all writable first, then readonly); every
    other account, every program id, and every signer is a
    static key. That split is not a style choice: v0
    sanitization refuses signer and program-id accounts
    resolved through a lookup table, so naming one here is a
    ValueError instead of a transaction the validator would
    reject for a reason the caller did not intend. A table
    index past the end of the real table is deliberately
    still encodable: refusing it is the validator's job, and
    the lookup leg checks that it does."""
    loaded_writable = []
    loaded_readonly = []
    seen_loaded = set()
    for _table, writable, readonly in lookups:
        for entries, bucket in ((writable, loaded_writable),
                                (readonly, loaded_readonly)):
            for _index, pubkey in entries:
                if pubkey in seen_loaded:
                    raise ValueError(
                        "account named twice in lookups")
                seen_loaded.add(pubkey)
                bucket.append(pubkey)
    metas = {}

    def note(pubkey, signer, writable):
        old = metas.get(pubkey, (False, False))
        metas[pubkey] = (old[0] or signer, old[1] or writable)

    note(fee_payer.pubkey, True, True)
    for program_id, accounts, _ in instructions:
        if program_id in seen_loaded:
            raise ValueError(
                "program id cannot resolve via lookup table")
        note(program_id, False, False)
        for pubkey, signer, writable in accounts:
            if pubkey in seen_loaded:
                if signer:
                    raise ValueError(
                        "signer cannot resolve via lookup "
                        "table")
                continue
            note(pubkey, signer, writable)
    if fee_payer.pubkey in seen_loaded:
        raise ValueError("fee payer cannot resolve via "
                         "lookup table")

    def rank(item):
        pubkey, (signer, writable) = item
        return (0 if pubkey == fee_payer.pubkey else 1,
                0 if signer else 2, 0 if writable else 1)

    static_keys = [k for k, _ in sorted(metas.items(),
                                        key=rank)]
    index = {k: i for i, k in enumerate(static_keys)}
    for offset, pubkey in enumerate(
            loaded_writable + loaded_readonly):
        index[pubkey] = len(static_keys) + offset
    num_signers = sum(1 for k in static_keys if metas[k][0])
    num_ro_signed = sum(1 for k in static_keys
                        if metas[k][0] and not metas[k][1])
    num_ro_unsigned = sum(1 for k in static_keys
                          if not metas[k][0]
                          and not metas[k][1])
    # 0x80 is the version prefix: version 0 with the high bit
    # set, where a legacy message starts with its header.
    msg = b"\x80" + bytes([num_signers, num_ro_signed,
                           num_ro_unsigned])
    msg += _compact_u16(len(static_keys)) \
        + b"".join(static_keys) + blockhash
    msg += _compact_u16(len(instructions))
    for program_id, accounts, data in instructions:
        msg += bytes([index[program_id]])
        msg += _compact_u16(len(accounts))
        msg += bytes(index[a[0]] for a in accounts)
        msg += _compact_u16(len(data)) + data
    msg += _compact_u16(len(lookups))
    for table, writable, readonly in lookups:
        msg += table
        msg += _compact_u16(len(writable)) \
            + bytes(i for i, _pk in writable)
        msg += _compact_u16(len(readonly)) \
            + bytes(i for i, _pk in readonly)
    by_pubkey = {kp.pubkey: kp for kp in signers}
    sigs = [by_pubkey[k].sign(msg)
            for k in static_keys[:num_signers]]
    return _compact_u16(len(sigs)) + b"".join(sigs) + msg


# --- upgradeable loader deploy (no CLI) ---------------------------
# The solana CLI deploy path would not confirm its allocation tx
# against this VM's test validator (confirmed-commitment lag), so
# deploy is done with loader instructions directly: create buffer,
# initialize, write ELF in chunks, deploy with max data len.

LOADER = "BPFLoaderUpgradeab1e11111111111111111111111"
RENT_SYSVAR = "SysvarRent111111111111111111111111111111111"
CLOCK_SYSVAR = "SysvarC1ock11111111111111111111111111111111"
BUFFER_METADATA_LEN = 37


def _is_on_curve(pubkey):
    y = int.from_bytes(pubkey, "little") & ((1 << 255) - 1)
    if y >= _Q:
        return False
    # x^2 = (y^2 - 1) / (d y^2 + 1); on curve iff rhs is a
    # quadratic residue (or zero with sign bit clear).
    rhs = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    if rhs == 0:
        return not (pubkey[31] >> 7)
    return pow(rhs, (_Q - 1) // 2, _Q) == 1


def find_program_address(seeds, program_id):
    for bump in range(255, -1, -1):
        digest = hashlib.sha256(
            b"".join(seeds) + bytes([bump]) + program_id
            + b"ProgramDerivedAddress").digest()
        if not _is_on_curve(digest):
            return digest, bump
    raise RuntimeError("no PDA bump found")


def write_buffer(url, payer, elf, authority=None):
    """Create + initialize + fill a loader buffer. The buffer
    authority defaults to the payer; a different authority is
    how the buffer-authority-mismatch refusal is produced.
    Returns (buffer_kp, steps); a failed write is the last
    step."""
    authority = authority or payer
    loader = chain.b58decode(LOADER)
    buffer_kp = Keypair()
    space = BUFFER_METADATA_LEN + len(elf)
    rent = _rpc(url, "getMinimumBalanceForRentExemption", [space])
    steps = []
    sig, status = _send(url, payer, [payer, buffer_kp], [(
        chain.b58decode(SYSTEM_PROGRAM),
        [(payer.pubkey, True, True),
         (buffer_kp.pubkey, True, True)],
        struct.pack("<IQQ", 0, rent, space) + loader)])
    steps.append({"step": "createBuffer", "sig": sig,
                  "err": status.get("err")})
    sig, status = _send(url, payer, [payer, authority], [(
        loader,
        [(buffer_kp.pubkey, False, True),
         (authority.pubkey, True, False)],
        struct.pack("<I", 0))])  # InitializeBuffer
    steps.append({"step": "initializeBuffer", "sig": sig,
                  "err": status.get("err")})
    chunk = 900
    for offset in range(0, len(elf), chunk):
        part = elf[offset:offset + chunk]
        sig, status = _send(url, payer, [payer, authority], [(
            loader,
            [(buffer_kp.pubkey, False, True),
             (authority.pubkey, True, False)],
            struct.pack("<IIQ", 1, offset, len(part)) + part)])
        if status.get("err") is not None:
            steps.append({"step": f"write@{offset}", "sig": sig,
                          "err": status.get("err")})
            return buffer_kp, steps
    steps.append({"step": f"write x{-(-len(elf) // chunk)}",
                  "err": None})
    return buffer_kp, steps


def deploy_program(url, payer, program_kp, elf):
    loader = chain.b58decode(LOADER)
    buffer_kp, steps = write_buffer(url, payer, elf)
    if any(step["err"] is not None for step in steps):
        return steps
    programdata, _bump = find_program_address(
        [program_kp.pubkey], loader)
    # Program account: 36 bytes, owned by loader, program keypair
    # signs its creation.
    rent36 = _rpc(url, "getMinimumBalanceForRentExemption", [36])
    sig, status = _send(url, payer, [payer, program_kp], [(
        chain.b58decode(SYSTEM_PROGRAM),
        [(payer.pubkey, True, True),
         (program_kp.pubkey, True, True)],
        struct.pack("<IQQ", 0, rent36, 36) + loader)])
    steps.append({"step": "createProgramAccount", "sig": sig,
                  "err": status.get("err")})
    if status.get("err") is not None:
        return steps
    sig, status = _send(url, payer, [payer, program_kp], [(
        loader,
        [(payer.pubkey, True, True),
         (programdata, False, True),
         (program_kp.pubkey, True, True),
         (buffer_kp.pubkey, False, True),
         (chain.b58decode(RENT_SYSVAR), False, False),
         (chain.b58decode(CLOCK_SYSVAR), False, False),
         (chain.b58decode(SYSTEM_PROGRAM), False, False),
         (payer.pubkey, True, False)],
        struct.pack("<IQ", 2, len(elf)))])  # DeployWithMaxDataLen
    steps.append({"step": "deploy", "sig": sig,
                  "err": status.get("err")})
    return steps


# --- program lifecycle: upgrade, rotate authority, go immutable ---
# The receipt thesis, exercised on validator state: a receipt
# pinned to the first deploy must read stale after an upgrade
# (ELF hash moves), stale again after an authority rotation
# (authority moves, bytes do not), and the program must end
# immutable when the authority is set to none.

def upgraded_variant(elf):
    """A same-length variant standing in for a new build: one
    byte of a log string in .rodata changes, code paths do not.
    Labelled as a stand-in wherever the result is reported; a
    real second build would change more bytes, not fewer."""
    old = b"channel opened: cap "
    assert elf.count(old) == 1, "log string anchor moved"
    return elf.replace(old, b"channel opened; cap ")


def upgrade_instruction(program_kp, buffer_kp, spill_pubkey,
                        authority_pubkey):
    loader = chain.b58decode(LOADER)
    programdata, _bump = find_program_address(
        [program_kp.pubkey], loader)
    return (loader,
            [(programdata, False, True),
             (program_kp.pubkey, False, True),
             (buffer_kp.pubkey, False, True),
             (spill_pubkey, False, True),
             (chain.b58decode(RENT_SYSVAR), False, False),
             (chain.b58decode(CLOCK_SYSVAR), False, False),
             (authority_pubkey, True, False)],
            struct.pack("<I", 3))  # Upgrade


def set_authority_instruction(program_kp, authority_pubkey,
                              new_authority_pubkey):
    """Loader SetAuthority (variant 4). The new authority is
    an account reference, not instruction data; omitting it
    makes the program immutable."""
    loader = chain.b58decode(LOADER)
    programdata, _bump = find_program_address(
        [program_kp.pubkey], loader)
    accounts = [(programdata, False, True),
                (authority_pubkey, True, False)]
    if new_authority_pubkey is not None:
        accounts.append((new_authority_pubkey, False, False))
    return (loader, accounts, struct.pack("<I", 4))


def set_authority_checked_instruction(program_kp,
                                      current_pubkey,
                                      new_pubkey,
                                      new_signer=True):
    """Loader SetAuthorityChecked (variant 7): like
    SetAuthority, but the new authority must also sign.
    new_signer=False produces the missing-signature refusal."""
    loader = chain.b58decode(LOADER)
    programdata, _bump = find_program_address(
        [program_kp.pubkey], loader)
    return (loader,
            [(programdata, False, True),
             (current_pubkey, True, False),
             (new_pubkey, new_signer, False)],
            struct.pack("<I", 7))


def extend_program_instruction(program_kp, payer_pubkey,
                               additional_bytes):
    """Loader ExtendProgram (variant 6): grow ProgramData by
    additional_bytes (minimum 10240 under current rules),
    payer funds the rent difference. Note: a future feature
    gate removes this variant and Upgrade auto-resizes; the
    leg records observed behavior rather than assuming."""
    loader = chain.b58decode(LOADER)
    programdata, _bump = find_program_address(
        [program_kp.pubkey], loader)
    return (loader,
            [(programdata, False, True),
             (program_kp.pubkey, False, True),
             (chain.b58decode(SYSTEM_PROGRAM), False, False),
             (payer_pubkey, True, True)],
            struct.pack("<II", 6, additional_bytes))


def close_instruction(account_pubkey, recipient_pubkey,
                      authority_pubkey, program_kp=None):
    """Loader Close (variant 5): close a buffer, or a
    ProgramData account (program account reference required),
    returning lamports to the recipient. Authority must sign."""
    loader = chain.b58decode(LOADER)
    accounts = [(account_pubkey, False, True),
                (recipient_pubkey, False, True),
                (authority_pubkey, True, False)]
    if program_kp is not None:
        accounts.append((program_kp.pubkey, False, True))
    return (loader, accounts, struct.pack("<I", 5))


_INVOKE_RE = re.compile(
    r"^Program (\S+) invoke \[(\d+)\]$")
_RETURN_RE = re.compile(
    r"^Program return: (\S+) (\S+)$")


def cpi_log_evidence(logs):
    """Program log lines -> CPI shape. Pure.

    Invoke lines carry the call depth (1 is the top-level
    instruction, 2+ is a CPI); return lines carry the
    base64 return data a callee set with sol_set_return_data.
    This records what the runtime logged, nothing inferred:
    a program that CPIs without the runtime logging it would
    not appear, and no claim is made beyond the log."""
    invokes = []
    return_data = []
    for line in logs or []:
        match = _INVOKE_RE.match(line)
        if match:
            invokes.append({"program_id": match.group(1),
                            "depth": int(match.group(2))})
            continue
        match = _RETURN_RE.match(line)
        if match:
            try:
                size = len(base64.b64decode(match.group(2)))
            except ValueError:
                size = None
            return_data.append({
                "program_id": match.group(1),
                "data_base64": match.group(2),
                "data_len": size})
    inner = []
    for invoke in invokes:
        if invoke["depth"] > 1 \
                and invoke["program_id"] not in inner:
            inner.append(invoke["program_id"])
    return {"invokes": invokes,
            "max_depth": max((i["depth"] for i in invokes),
                             default=0),
            "inner_program_ids": inner,
            "return_data": return_data}


def parse_tx_evidence(result):
    """getTransaction result -> slot/fee/CU/log tail. Pure, so
    the shape is unit-tested without a validator. Missing
    meta fields stay None: evidence is recorded where the
    backend provides it, never invented."""
    if not result:
        return {"available": False, "slot": None, "fee": None,
                "compute_units": None, "err": None,
                "log_tail": [], "cpi": cpi_log_evidence([]),
                "inner_instruction_count": None,
                "inner_max_stack_height": None,
                "version": None, "loaded_addresses": None}
    meta = result.get("meta") or {}
    logs = meta.get("logMessages") or []
    inner = [ix for group in meta.get("innerInstructions") or []
             for ix in group.get("instructions") or []]
    return {"available": True,
            "slot": result.get("slot"),
            "fee": meta.get("fee"),
            "compute_units": meta.get("computeUnitsConsumed"),
            "err": meta.get("err"),
            "log_tail": logs[-3:],
            "cpi": cpi_log_evidence(logs),
            "inner_instruction_count": len(inner),
            "inner_max_stack_height": max(
                (ix.get("stackHeight") or 0 for ix in inner),
                default=0),
            # "legacy" or 0 for a versioned transaction, and
            # the addresses the runtime resolved through its
            # lookup tables, where the backend reports them.
            "version": result.get("version"),
            "loaded_addresses": meta.get("loadedAddresses")}


# --- pinned real Memo ELF leg --------------------------------------
# Fixture provenance: the deployed account bytes at the canonical
# Memo id, fetched read-only and checked in only because their
# sha256 equals the pin in proof/receipts/memo-v2-2026-12-23.json
# (memo_bridge.MEMO_ELF_SHA256); the leg re-asserts that hash
# before preloading, so a swapped fixture fails instead of
# executing. Anyone can re-fetch the account and compare hashes.

MEMO_FIXTURE = HERE / "fixtures" / "memo-v2.so"
MEMO_LOADER = "BPFLoader2111111111111111111111111111111111"


def memo_cases(payer_pubkey, other_pubkey):
    """(label, signers, accounts, data) rows for the Memo leg.
    signers is the model's view of the account list; expected
    outcome/error kind come from memo_bridge.memo_model_full,
    never hand-written here. other_pubkey never signs."""
    return [
        ("valid-signer", (True,),
         [(payer_pubkey, True, False)], b"hi meridian"),
        ("valid-multibyte-signer", (True,),
         [(payer_pubkey, True, False)],
         "caf\u00e9 \u2014 ok".encode()),
        ("invalid-overlong-signer", (True,),
         [(payer_pubkey, True, False)], b"\xc0\x80"),
        ("invalid-surrogate-signer", (True,),
         [(payer_pubkey, True, False)], b"\xed\xa0\x80"),
        ("unsigned-account", (False,),
         [(other_pubkey, False, False)], b"hi"),
        ("unsigned-second", (True, False),
         [(payer_pubkey, True, False),
          (other_pubkey, False, False)], b"hi"),
        ("zero-accounts-valid", (), [], b"hi"),
        ("zero-accounts-invalid", (), [], b"\xff"),
    ]


def instruction_error_kind(err):
    """getSignatureStatuses err -> error kind string or None.
    Pure, so the shape is unit-tested without a validator."""
    if not err:
        return None
    detail = err.get("InstructionError") \
        if isinstance(err, dict) else None
    if isinstance(detail, list) and len(detail) == 2:
        kind = detail[1]
        if isinstance(kind, str):
            return kind
        if isinstance(kind, dict) and kind:
            return next(iter(kind))
    return str(err)


def _memo_leg(url, payer):
    """Execute the preloaded pinned Memo ELF and tie it back.

    Preload happens at validator start (see run()); this leg
    only sends transactions and reads state back."""
    elf = MEMO_FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    memo_key = chain.b58decode(memo_bridge.MEMO_PROGRAM_ID)
    other = Keypair().pubkey
    rows = []
    for label, signers, accounts, data in memo_cases(
            payer.pubkey, other):
        model = memo_bridge.memo_model_full(signers, data)
        sig, status = _send(url, payer, [payer],
                            [(memo_key, accounts, data)])
        err = status.get("err")
        actual_kind = instruction_error_kind(err)
        rows.append({
            "label": label,
            "signers": list(signers),
            "data_hex": data.hex(),
            "sig": sig,
            "err": err,
            "model_ok": model["ok"],
            "actual_ok": err is None,
            "model_error_kind": model["error_kind"],
            "actual_error_kind": actual_kind,
            "agree": model["ok"] == (err is None)
                     and model["error_kind"] == actual_kind,
            "evidence": _tx_evidence(url, sig),
        })
    info = _read_program(
        url, memo_bridge.MEMO_PROGRAM_ID,
        lambda i: i.get("bytecode_sha256")
        == memo_bridge.MEMO_ELF_SHA256)
    tie = chain.tie(memo_bridge.MEMO_PROGRAM_ID,
                    memo_bridge.MEMO_ELF_SHA256, url, fetched=info)
    receipt = receipt_mod.build_receipt(
        memo_bridge.MEMO_PROGRAM_ID, url,
        label="local validator pinned Memo (preload)",
        commitment="confirmed")
    verdict = _receipt_verdict(url, receipt, "fresh")
    return {
        "program_id": memo_bridge.MEMO_PROGRAM_ID,
        "fixture": "proof/fixtures/memo-v2.so",
        "elf_bytes": len(elf),
        "elf_sha256": elf_sha,
        "pin_sha256": memo_bridge.MEMO_ELF_SHA256,
        "fixture_matches_pin":
            elf_sha == memo_bridge.MEMO_ELF_SHA256,
        "sbpf_version": elf[0x30] if len(elf) > 0x30 else None,
        "loader_deploy_attempted": False,
        "note": "preloaded into genesis state at the canonical "
                "id, not deployed through the upgradeable "
                "loader: the ELF is sBPF v0 under the immutable "
                "loader and the current upgradeable loader "
                "refuses pre-v3 deploys. Execution and the "
                "receipt read path are exercised on the real "
                "pinned bytes; deploying them is not",
        "readback": {
            "found": info.get("found"),
            "owner": info.get("owner"),
            "loader": info.get("loader"),
            "executable": info.get("executable"),
            "bytecode_len": info.get("bytecode_len"),
            "bytecode_sha256": info.get("bytecode_sha256"),
            # Agave genesis preload wraps the ELF in the
            # upgradeable loader with the system program as
            # authority, which cannot sign an upgrade; report
            # that as no usable authority and keep the raw value.
            "upgrade_authority": None if info.get(
                "upgrade_authority") in (
                    None, "11111111111111111111111111111111")
                else info.get("upgrade_authority"),
            "upgrade_authority_raw": info.get("upgrade_authority"),
        },
        "tie_verdict": tie["verdict"],
        "receipt_verdict": verdict["verdict"],
        "receipt_elf_sha256":
            receipt["program"]["bytecode_sha256"],
        "cases": rows,
        "all_agree": all(r["agree"] for r in rows),
    }


# --- pinned real token + Associated Token + lookup table legs ---
# Same fixture rule as Memo: the deployed account bytes at the
# canonical ids, checked in only because their sha256 equals
# the pin in the checked-in receipt (spl-token-2026-12-23 /
# spl-token-2022-2026-12-26-behavior /
# associated-token-2026-12-24 /
# address-lookup-table-2026-12-26); run() re-asserts every
# pin before preloading, so a swapped fixture fails instead
# of executing. Anyone can re-fetch the accounts and compare.

TOKEN_FIXTURE = HERE / "fixtures" / "spl-token.so"
TOKEN_ELF_SHA256 = ("8190d3f7ceb6cb7a7a8d8924bff89f9f611e15ce1"
                    "f806f2b6237f3311a98f697")
TOKEN_2022_FIXTURE = HERE / "fixtures" / "spl-token-2022.so"
TOKEN_2022_ELF_SHA256 = ("15a2e615a42e20f31714bbaaee43002ae6f1"
                         "cda2e8d7118243117ab3c1342e2d")
ATA_PROGRAM_ID = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
ATA_FIXTURE = HERE / "fixtures" / "associated-token.so"
ATA_ELF_SHA256 = ("6804554e69fd3a58caa191dc4a58f4c67223d30ca28"
                  "ab8987f39fc18d2f7374d")
LOOKUP_TABLE_PROGRAM_ID = \
    "AddressLookupTab1e1111111111111111111111111"
LOOKUP_TABLE_FIXTURE = HERE / "fixtures" / \
    "address-lookup-table.so"
LOOKUP_TABLE_ELF_SHA256 = (
    "e264e1537c5ee1252aae1fa476c25000b641357bc6af4efab65f"
    "314160a99570")

# Every pinned ELF preloaded at its canonical id, Memo first:
# (label, program_id, fixture, pin_sha256).
PRELOADED_PROGRAMS = [
    ("memo", memo_bridge.MEMO_PROGRAM_ID, MEMO_FIXTURE,
     memo_bridge.MEMO_ELF_SHA256),
    ("spl-token", behavior.TOKEN_PROGRAM_ID, TOKEN_FIXTURE,
     TOKEN_ELF_SHA256),
    ("spl-token-2022", behavior.TOKEN_2022_PROGRAM_ID,
     TOKEN_2022_FIXTURE, TOKEN_2022_ELF_SHA256),
    ("associated-token", ATA_PROGRAM_ID, ATA_FIXTURE,
     ATA_ELF_SHA256),
    ("address-lookup-table", LOOKUP_TABLE_PROGRAM_ID,
     LOOKUP_TABLE_FIXTURE, LOOKUP_TABLE_ELF_SHA256),
]



# Leg registry for the MERIDIAN_VALIDATOR_LEGS filter.
# Names are the run() result keys, in execution order;
# "lifecycle" is the settlement deploy/upgrade/receipt
# core. Unset filter runs every leg (the full cumulative
# run stays the ship gate in Agave CI); a comma list runs
# only those legs, so one leg can be iterated locally
# without re-executing all the others. The ATA legs read
# the mint their token leg initialized, so selecting one
# also runs that token leg (reported in legs_run).
LEG_NAMES = (
    "lifecycle",
    "memo",
    "token",
    "token_2022",
    "associated_token",
    "associated_token_2022",
    "associated_token_recover_nested",
    "associated_token_recover_nested_2022",
    "associated_token_recover_nested_2022_extension",
    "associated_token_recover_nested_destination",
    "associated_token_recover_nested_destination_2022",
    "token_multisig",
    "token_2022_multisig",
    "token_multisig_authority",
    "token_2022_multisig_authority",
    "token_multisig_delegate_close",
    "token_2022_multisig_delegate_close",
    "token_multisig_owner_delegate",
    "token_2022_multisig_owner_delegate",
    "token_multisig_set_authority",
    "token_2022_multisig_set_authority",
    "token_multisig_checked_burn",
    "token_2022_multisig_checked_burn",
    "token_multisig_delegate_burn",
    "token_2022_multisig_delegate_burn",
    "token_multisig_native",
    "token_2022_multisig_native",
    "token_multisig_init_shapes",
    "token_2022_multisig_init_shapes",
    "token_multisig_account_init",
    "token_2022_multisig_account_init",
    "token_multisig_mint_init",
    "token_2022_multisig_mint_init",
    "token_multisig_query",
    "token_2022_multisig_query",
    "token_multisig_data_shapes",
    "token_2022_multisig_data_shapes",
    "token_2022_multisig_extensions",
    "token_2022_multisig_default_state",
    "token_2022_multisig_nontransferable_interest",
    "token_2022_multisig_metadata_pointer",
    "token_2022_multisig_memo_cpi_guard",
    "token_2022_multisig_group_member",
    "address_lookup_table",
    "address_lookup_table_close_cap",
    "v0_lookup_table",
)
LEG_DEPENDENCIES = {
    "associated_token": ("token",),
    "associated_token_2022": ("token_2022",),
}
# Result key -> run() local holding that leg.
LEG_RESULT_VARS = {
    "memo": "memo",
    "token": "token",
    "token_2022": "token_2022",
    "associated_token": "associated_token",
    "associated_token_2022": "ata_2022",
    "associated_token_recover_nested": "recover_nested",
    "associated_token_recover_nested_2022":
        "recover_nested_2022",
    "associated_token_recover_nested_2022_extension":
        "recover_nested_2022_extension",
    "associated_token_recover_nested_destination":
        "recover_nested_destination",
    "associated_token_recover_nested_destination_2022":
        "recover_nested_destination_2022",
    "token_multisig": "multisig",
    "token_2022_multisig": "multisig_2022",
    "token_multisig_authority": "multisig_authority",
    "token_2022_multisig_authority":
        "multisig_authority_2022",
    "token_multisig_delegate_close":
        "multisig_delegate_close",
    "token_2022_multisig_delegate_close":
        "multisig_delegate_close_2022",
    "token_multisig_owner_delegate":
        "multisig_owner_delegate",
    "token_2022_multisig_owner_delegate":
        "multisig_owner_delegate_2022",
    "token_multisig_set_authority":
        "multisig_set_authority",
    "token_2022_multisig_set_authority":
        "multisig_set_authority_2022",
    "token_multisig_checked_burn": "multisig_checked_burn",
    "token_2022_multisig_checked_burn":
        "multisig_checked_burn_2022",
    "token_multisig_delegate_burn":
        "multisig_delegate_burn",
    "token_2022_multisig_delegate_burn":
        "multisig_delegate_burn_2022",
    "token_multisig_native": "multisig_native",
    "token_2022_multisig_native": "multisig_native_2022",
    "token_multisig_init_shapes": "multisig_init_shapes",
    "token_2022_multisig_init_shapes":
        "multisig_init_shapes_2022",
    "token_multisig_account_init": "multisig_account_init",
    "token_2022_multisig_account_init":
        "multisig_account_init_2022",
    "token_multisig_mint_init": "multisig_mint_init",
    "token_2022_multisig_mint_init":
        "multisig_mint_init_2022",
    "token_multisig_query": "multisig_query",
    "token_2022_multisig_query": "multisig_query_2022",
    "token_multisig_data_shapes": "multisig_data_shapes",
    "token_2022_multisig_data_shapes":
        "multisig_data_shapes_2022",
    "token_2022_multisig_extensions":
        "multisig_extensions",
    "token_2022_multisig_default_state":
        "multisig_default_state",
    "token_2022_multisig_nontransferable_interest":
        "multisig_nontransferable_interest",
    "token_2022_multisig_metadata_pointer":
        "multisig_metadata_pointer",
    "token_2022_multisig_memo_cpi_guard":
        "multisig_memo_cpi_guard",
    "token_2022_multisig_group_member":
        "multisig_group_member",
    "address_lookup_table": "lookup_table",
    "address_lookup_table_close_cap":
        "lookup_table_close_cap",
    "v0_lookup_table": "v0_lookup_table",
}


def parse_leg_filter(value=None):
    """Selected leg names in execution order. Pure.

    value None reads MERIDIAN_VALIDATOR_LEGS; unset means
    every leg. Otherwise value is a comma-separated
    string (or an iterable of names): whitespace is
    stripped, duplicates collapse, dependencies are
    added, and the result is in LEG_NAMES order whatever
    order was asked for. An empty filter or an unknown
    leg name raises ValueError naming the problem and
    the valid legs, so a typo fails before a validator
    boots instead of silently running everything (or
    nothing)."""
    if value is None:
        value = os.environ.get("MERIDIAN_VALIDATOR_LEGS")
        if value is None:
            return LEG_NAMES
    if not isinstance(value, str):
        value = ",".join(value)
    asked = [name.strip() for name in value.split(",")]
    asked = [name for name in asked if name]
    if not asked:
        raise ValueError(
            "MERIDIAN_VALIDATOR_LEGS names no legs; unset "
            "it to run all legs, or name legs from: "
            + ", ".join(LEG_NAMES))
    unknown = [name for name in asked
               if name not in LEG_NAMES]
    if unknown:
        raise ValueError(
            "unknown validator leg(s): "
            + ", ".join(sorted(set(unknown)))
            + "; valid legs: " + ", ".join(LEG_NAMES))
    selected = set(asked)
    for name in asked:
        selected.update(LEG_DEPENDENCIES.get(name, ()))
    return tuple(name for name in LEG_NAMES
                 if name in selected)



def fixture_pin_mismatches():
    """Preloaded fixtures whose bytes are not the pinned
    deployed bytes. Empty list means every fixture may be
    preloaded; run() refuses to boot otherwise."""
    mismatches = []
    for label, _pid, fixture, pin in PRELOADED_PROGRAMS:
        elf = fixture.read_bytes()
        sha = hashlib.sha256(elf).hexdigest()
        if sha != pin:
            mismatches.append({"label": label,
                               "fixture": str(fixture),
                               "sha256": sha, "pin_sha256": pin})
    return mismatches


def ata_address(owner_pubkey, mint_pubkey,
                token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Canonical associated token address: PDA of
    [owner, token program, mint] under the ATA program. The
    token program seed is what separates the SPL Token and
    Token-2022 ATAs for the same owner and mint."""
    return find_program_address(
        [owner_pubkey, chain.b58decode(token_program_id),
         mint_pubkey],
        chain.b58decode(ATA_PROGRAM_ID))


# --- Token-2022 MintCloseAuthority extension model -----------------
# Extension mint layout the model predicts byte for byte: the
# 82-byte base mint, zero padding up to the 165-byte token
# account length, a one-byte account type (0 before the mint
# is initialized, 1 = Mint after), then TLV entries of
# (u16 type, u16 length, value). MintCloseAuthority is type
# 3 with a 32-byte authority value, so the account is
# 165 + 1 + 4 + 32 = 202 bytes. One extension, sampled; no
# other extension layout is modeled here.
TOKEN_2022_EXT_MINT_LEN = 202
_MINT_CLOSE_AUTHORITY_TLV = 3


def token_2022_ext_mint_bytes(mint_authority, close_authority,
                              initialized=True):
    """Exact modeled bytes of the extension mint. Pure."""
    if initialized:
        base = behavior.encode_mint({
            "initialized": True, "decimals": behavior.DECIMALS,
            "supply": 0, "mint_authority": mint_authority,
            "freeze_authority": None})
    else:
        base = bytes(behavior.MINT_LEN)
    return (base
            + bytes(behavior.ACCOUNT_LEN - behavior.MINT_LEN)
            + bytes([1 if initialized else 0])
            + struct.pack("<HH", _MINT_CLOSE_AUTHORITY_TLV, 32)
            + close_authority)


def token_2022_extension_cases(payer_pubkey, mallory_pubkey):
    """(name, instruction, data, accounts, expect_ok, reason,
    model) rows for the MintCloseAuthority sequence. Pure:
    accounts are (role, signer, writable) over the roles
    ext_mint/payer/mallory, model is the exact ext_mint bytes
    after the step or "closed". Expected outcomes are stated
    here, never read back from the program: the extension
    must be initialized before the mint, cannot be
    re-initialized after, rotates only under its current
    authority (SetAuthority type 6), and only the rotated
    authority can close the zero-supply mint."""
    def meta(role, signer=False, writable=False):
        return (role, signer, writable)

    def coption(pubkey):
        return b"\x01" + pubkey

    before = token_2022_ext_mint_bytes(
        payer_pubkey, payer_pubkey, initialized=False)
    live = token_2022_ext_mint_bytes(payer_pubkey, payer_pubkey)
    rotated = token_2022_ext_mint_bytes(
        payer_pubkey, mallory_pubkey)
    return [
        ("initialize_mint_close_authority",
         "InitializeMintCloseAuthority",
         bytes([25]) + coption(payer_pubkey),
         [meta("ext_mint", writable=True)], True, None, before),
        ("initialize_extension_mint", "InitializeMint2",
         bytes([20, behavior.DECIMALS]) + payer_pubkey + b"\x00",
         [meta("ext_mint", writable=True)], True, None, live),
        ("reinitialize_mint_close_authority",
         "InitializeMintCloseAuthority",
         bytes([25]) + coption(mallory_pubkey),
         [meta("ext_mint", writable=True)], False,
         "extension cannot be initialized after the mint", live),
        ("rotate_close_authority_wrong_authority",
         "SetAuthority",
         bytes([6, 6]) + coption(mallory_pubkey),
         [meta("ext_mint", writable=True),
          meta("mallory", signer=True)], False,
         "signer is not the current close authority", live),
        ("rotate_close_authority", "SetAuthority",
         bytes([6, 6]) + coption(mallory_pubkey),
         [meta("ext_mint", writable=True),
          meta("payer", signer=True)], True, None, rotated),
        ("close_mint_wrong_authority", "CloseAccount",
         bytes([9]),
         [meta("ext_mint", writable=True),
          meta("payer", writable=True),
          meta("payer", signer=True)], False,
         "authority moved; the old authority cannot close "
         "the mint", rotated),
        ("close_mint_by_close_authority", "CloseAccount",
         bytes([9]),
         [meta("ext_mint", writable=True),
          meta("payer", writable=True),
          meta("mallory", signer=True)], True, None, "closed"),
    ]


def token_state_matches(model, actual):
    """Model account bytes vs validator readback. Pure.

    model maps role -> expected bytes, or "closed" for the
    account the model says CloseAccount removed; actual maps
    role -> bytes read over RPC, or None when the account is
    absent or holds zero lamports (the runtime purges it, so
    absence is the only readable form of closed)."""
    for role, expected in model.items():
        if expected == "closed":
            if actual.get(role) is not None:
                return False
        elif actual.get(role) != expected:
            return False
    return True


def _read_account(url, pubkey):
    """(lamports, data or None) at processed commitment: the
    transactions are already confirmed processed, and
    confirmed reads lag a fresh validator. Zero lamports
    reads as closed (None data), matching the model."""
    value = _rpc(url, "getAccountInfo", [
        chain.b58encode(pubkey),
        {"encoding": "base64", "commitment": "processed"}])["value"]
    if value is None or value["lamports"] == 0:
        return 0, None
    return value["lamports"], base64.b64decode(value["data"][0])


def _preloaded_readback(url, program_id, fixture, pin, label):
    """RPC hash tie + fresh local receipt for a preloaded
    pinned program, authority normalized like the Memo leg:
    an Agave genesis preload wraps the ELF in the upgradeable
    loader with the system program as authority, which cannot
    sign an upgrade, so that reads as no usable authority
    with the raw value kept beside it."""
    elf = fixture.read_bytes()
    info = _read_program(
        url, program_id,
        lambda i: i.get("bytecode_sha256") == pin)
    tie = chain.tie(program_id, pin, url, fetched=info)
    receipt = receipt_mod.build_receipt(
        program_id, url, label=label, commitment="confirmed")
    verdict = _receipt_verdict(url, receipt, "fresh")
    return {
        "program_id": program_id,
        "fixture": f"proof/fixtures/{fixture.name}",
        "elf_bytes": len(elf),
        "elf_sha256": hashlib.sha256(elf).hexdigest(),
        "pin_sha256": pin,
        "fixture_matches_pin":
            hashlib.sha256(elf).hexdigest() == pin,
        "sbpf_version": elf[0x30] if len(elf) > 0x30 else None,
        "loader_deploy_attempted": False,
        "readback": {
            "found": info.get("found"),
            "owner": info.get("owner"),
            "loader": info.get("loader"),
            "executable": info.get("executable"),
            "bytecode_len": info.get("bytecode_len"),
            "bytecode_sha256": info.get("bytecode_sha256"),
            "upgrade_authority": None if info.get(
                "upgrade_authority") in (None, SYSTEM_PROGRAM)
                else info.get("upgrade_authority"),
            "upgrade_authority_raw": info.get("upgrade_authority"),
        },
        "tie_verdict": tie["verdict"],
        "receipt_verdict": verdict["verdict"],
        "receipt_elf_sha256":
            receipt["program"]["bytecode_sha256"],
    }


def _token_2022_extension_leg(url, payer, keys, keypairs):
    """MintCloseAuthority sequence on the preloaded
    Token-2022 ELF, exact bytes read back after every case.

    keys/keypairs are the Token-2022 behavior roles (payer
    and mallory already funded by _token_leg setup); the
    extension mint is a separate deterministic throwaway.
    The close destination is the payer role, whose lamports
    must rise by exactly the closed mint's lamports (fees
    are the validator payer's, not the role's)."""
    program_id = behavior.TOKEN_2022_PROGRAM_ID
    token_key = chain.b58decode(program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    ext_kp = Keypair(behavior.token_role_seed(
        "ext-mint", program_id))
    roles = {"ext_mint": ext_kp.pubkey, "payer": keys["payer"],
             "mallory": keys["mallory"]}
    rent = _rpc(url, "getMinimumBalanceForRentExemption",
                [TOKEN_2022_EXT_MINT_LEN])
    sig, status = _send(url, payer, [payer, ext_kp], [(
        system_key,
        [(payer.pubkey, True, True),
         (ext_kp.pubkey, True, True)],
        struct.pack("<IQQ", 0, rent, TOKEN_2022_EXT_MINT_LEN)
        + token_key)])
    setup = [{"step": "create-ext-mint", "sig": sig,
              "err": status.get("err"), "rent_lamports": rent}]
    rows = []
    dest_before_close = None
    mint_lamports_before_close = None
    for name, instruction, data, accounts, expect_ok, reason, \
            model in token_2022_extension_cases(
                keys["payer"], keys["mallory"]):
        if name == "close_mint_by_close_authority":
            dest_before_close = _read_account(
                url, keys["payer"])[0]
            mint_lamports_before_close = _read_account(
                url, ext_kp.pubkey)[0]
        resolved = [(roles[role], signer, writable)
                    for role, signer, writable in accounts]
        signers = [payer] + [keypairs[role]
                             for role, signer, _w in accounts
                             if signer]
        sig, status = _send(url, payer, signers,
                            [(token_key, resolved, data)])
        err = status.get("err")
        lamports, actual = _read_account(url, ext_kp.pubkey)
        state_match = token_state_matches(
            {"ext_mint": model}, {"ext_mint": actual})
        rows.append({
            "name": name,
            "instruction": instruction,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "state_match": state_match,
            "model_sha256": "closed" if model == "closed"
                            else hashlib.sha256(
                                model).hexdigest(),
            "actual_sha256": None if actual is None
                             else hashlib.sha256(
                                 actual).hexdigest(),
            "account_lamports": lamports,
            "agree": (err is None) == expect_ok and state_match,
            "evidence": _tx_evidence(url, sig),
        })
    dest_after = _read_account(url, keys["payer"])[0]
    mint_lamports_after, mint_data_after = _read_account(
        url, ext_kp.pubkey)
    return {
        "extension": "MintCloseAuthority",
        "account_len": TOKEN_2022_EXT_MINT_LEN,
        "mint_address": chain.b58encode(ext_kp.pubkey),
        "setup": setup,
        "cases": rows,
        "mint_closed": mint_data_after is None
                       and mint_lamports_after == 0,
        "destination_lamports_delta":
            None if dest_before_close is None
            else dest_after - dest_before_close,
        "mint_lamports_before_close":
            mint_lamports_before_close,
        "all_agree": all(s["err"] is None for s in setup)
                     and all(r["agree"] for r in rows)
                     and mint_data_after is None
                     and mint_lamports_after == 0
                     and dest_before_close is not None
                     and dest_after - dest_before_close
                     == mint_lamports_before_close,
        "note": "one extension sampled on a zero-supply mint: "
                "initialize-before-mint, re-initialize "
                "refusal, authority rotation, wrong-authority "
                "close refusal, close by the rotated "
                "authority. Other extensions, extension "
                "combinations, and closing a mint that ever "
                "held supply are not exercised",
    }


def _token_leg(url, payer,
               program_id=behavior.TOKEN_PROGRAM_ID,
               fixture=TOKEN_FIXTURE, pin=TOKEN_ELF_SHA256,
               label="SPL Token",
               receipt_label="local validator pinned SPL Token "
                             "(preload)",
               mainnet_note="on mainnet the program sits "
                            "under the upgradeable loader "
                            "with no upgrade authority "
                            "(receipt spl-token-2026-12-23)"):
    """Execute a pinned token ELF through the behavior model
    on the validator.

    The model (behavior.token_cases) is the same fixed
    25-case sequence the LiteSVM behavior leg runs for this
    program id; here each case is a signed validator
    transaction and the mint/src/dst bytes are read back
    over RPC after every case, refusals included, and
    compared byte for byte. Token-2022 additionally runs
    the MintCloseAuthority extension sequence. Returns
    (leg_dict, mint_pubkey) for the ATA leg."""
    keys, cases = behavior.token_cases(program_id)
    keypairs = {role: Keypair(behavior.token_role_seed(
                    role, program_id))
                for role in keys}
    token_key = chain.b58decode(program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    setup = []
    # Fund the two signer roles so CloseAccount has a live
    # destination and mallory can sign; the validator payer
    # pays every fee. Throwaway deterministic keys, local
    # validator only, never fund them on a real cluster.
    for role in ("payer", "mallory"):
        sig, status = _send(url, payer, [payer], [(
            system_key,
            [(payer.pubkey, True, True), (keys[role], False, True)],
            struct.pack("<IQ", 2, 2_000_000))])  # Transfer
        setup.append({"step": f"fund-{role}", "sig": sig,
                      "err": status.get("err")})
    for role, space in (("mint", behavior.MINT_LEN),
                        ("src", behavior.ACCOUNT_LEN),
                        ("dst", behavior.ACCOUNT_LEN)):
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [space])
        sig, status = _send(url, payer, [payer, keypairs[role]], [(
            system_key,
            [(payer.pubkey, True, True), (keys[role], True, True)],
            struct.pack("<IQQ", 0, rent, space) + token_key)])
        setup.append({"step": f"create-{role}", "sig": sig,
                      "err": status.get("err")})
    rows = []
    for case in cases:
        accounts = [(keys[a["role"]], a["signer"], a["writable"])
                    for a in case["accounts"]]
        signers, seen = [payer], {payer.pubkey}
        for a in case["accounts"]:
            if a["signer"] and keys[a["role"]] not in seen:
                seen.add(keys[a["role"]])
                signers.append(keypairs[a["role"]])
        sig, status = _send(url, payer, signers,
                            [(token_key, accounts, case["data"])])
        err = status.get("err")
        actual = {role: _read_account(url, keys[role])[1]
                  for role in ("mint", "src", "dst")}
        state_match = token_state_matches(case["model"], actual)
        rows.append({
            "name": case["name"],
            "instruction": case["instruction"],
            "expect_ok": case["expect_ok"],
            "expect_reason": case["expect_reason"],
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "state_match": state_match,
            "invariants": case["invariants"],
            "agree": (err is None) == case["expect_ok"]
                     and state_match,
            "evidence": _tx_evidence(url, sig),
        })
    _lamports, mint_data = _read_account(url, keys["mint"])
    _lamports, src_data = _read_account(url, keys["src"])
    dst_lamports, dst_data = _read_account(url, keys["dst"])
    extension = None
    if program_id == behavior.TOKEN_2022_PROGRAM_ID:
        extension = _token_2022_extension_leg(
            url, payer, keys, keypairs)
    leg = _preloaded_readback(
        url, program_id, fixture, pin, receipt_label)
    leg.update({
        "label": label,
        "note": "preloaded into genesis state at the canonical "
                "id, not deployed through the upgradeable "
                "loader: the ELF is sBPF v0 and the current "
                "upgradeable loader refuses pre-v3 deploys; "
                + mainnet_note
                + "; the preload wrapping differs, the "
                "executed bytes are the pinned bytes. The 25 "
                "cases are the fixed behavior-model sample, "
                "compared byte for byte after every case; "
                "not a proof over all inputs and not an audit",
        "setup": setup,
        "cases": rows,
        "all_agree": all(s["err"] is None for s in setup)
                     and all(r["agree"] for r in rows)
                     and (extension is None
                          or extension["all_agree"]),
        "final_mint": behavior.decode_mint(mint_data)
                      if mint_data else None,
        "final_src": behavior.decode_account(src_data)
                     if src_data else None,
        "dst_closed": dst_data is None and dst_lamports == 0,
        "mint_address": chain.b58encode(keys["mint"]),
    })
    if extension is not None:
        leg["extension"] = extension
    return leg, keys["mint"]


def _ata_leg(url, payer, mint_pubkey,
             token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Create the canonical ATA for a token leg's mint.

    The ATA program CPIs into the mint's token program
    (account-size query answered through return data, then
    initialize) and the System program (createAccount); the
    invoke depths, inner instructions, and return-data line
    in getTransaction are the CPI evidence. A second plain
    Create must be refused and CreateIdempotent must succeed
    without changing the account. Run for both token
    programs: the Token-2022 mint here carries no
    extensions, but the ATA program still initializes an
    ImmutableOwner extension on the new account, so that
    ATA is 170 bytes (165 base + account-type byte + TLV
    header) against SPL Token's 165; the exact tail bytes
    are modeled. ATAs for mints carrying extensions are
    not exercised."""
    ata_key = chain.b58decode(ATA_PROGRAM_ID)
    token_key = chain.b58decode(token_program_id)
    address, bump = ata_address(payer.pubkey, mint_pubkey,
                                token_program_id)
    accounts = [(payer.pubkey, True, True),
                (address, False, True),
                (payer.pubkey, False, False),
                (mint_pubkey, False, False),
                (chain.b58decode(SYSTEM_PROGRAM), False, False),
                (token_key, False, False)]
    rows = []
    snapshots = []
    for label, data, expect_ok in (
            ("create", b"\x00", True),
            ("create-again", b"\x00", False),
            ("create-idempotent", b"\x01", True)):
        sig, status = _send(url, payer, [payer],
                            [(ata_key, accounts, data)])
        err = status.get("err")
        lamports, account_data = _read_account(url, address)
        snapshots.append((lamports, account_data))
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "evidence": _tx_evidence(url, sig),
        })
    lamports, account_data = snapshots[-1]
    decoded = behavior.decode_account(account_data) \
        if account_data else None
    value = _rpc(url, "getAccountInfo", [
        chain.b58encode(address),
        {"encoding": "base64", "commitment": "processed"}])["value"]
    create_cpi = rows[0]["evidence"]["cpi"]
    # Exact modeled account bytes: the 165-byte base account,
    # plus for Token-2022 the ImmutableOwner tail the ATA
    # program initializes (account type 2, TLV type 7,
    # length 0). SPL Token ATAs have no tail.
    expected_tail = b""
    if token_program_id == behavior.TOKEN_2022_PROGRAM_ID:
        expected_tail = bytes([2]) + struct.pack("<HH", 7, 0)
    expected_bytes = behavior.encode_account({
        "initialized": True, "mint": mint_pubkey,
        "owner": payer.pubkey, "amount": 0, "delegate": None,
        "state": 1, "is_native": None, "delegated_amount": 0,
        "close_authority": None}) + expected_tail
    leg = _preloaded_readback(
        url, ATA_PROGRAM_ID, ATA_FIXTURE, ATA_ELF_SHA256,
        "local validator pinned Associated Token (preload)")
    leg.update({
        "note": "preloaded into genesis state at the canonical "
                "id, not deployed through the upgradeable "
                "loader: the ELF is sBPF v0 under the immutable "
                "loader on mainnet (receipt associated-token-"
                "2026-12-24) and the current upgradeable loader "
                "refuses pre-v3 deploys. Create CPIs into the "
                "mint's token program and the System program "
                "at depth 2; the token account-size answer "
                "arrives as return data in the log. "
                "RecoverNested runs in its own leg; ATAs "
                "for mints carrying extensions are not "
                "exercised; not an audit",
        "token_program_id": token_program_id,
        "ata_address": chain.b58encode(address),
        "ata_bump": bump,
        "owner": payer.address,
        "mint": chain.b58encode(mint_pubkey),
        "cases": rows,
        "account_owner": value["owner"] if value else None,
        "account_lamports": lamports,
        "account_data_len": len(account_data)
                            if account_data else 0,
        "expected_account_data_len": len(expected_bytes),
        "account_extension_tail_hex":
            account_data[behavior.ACCOUNT_LEN:].hex()
            if account_data else None,
        "expected_extension_tail_hex": expected_tail.hex(),
        "account_bytes_match": account_data == expected_bytes,
        "decoded": decoded,
        "unchanged_after_refusal_and_idempotent":
            snapshots[0] == snapshots[1] == snapshots[2]
            and snapshots[0][1] is not None,
        "cpi_max_depth": create_cpi["max_depth"],
        "cpi_inner_program_ids": create_cpi["inner_program_ids"],
        "return_data": create_cpi["return_data"],
        "all_agree": all(r["actual_ok"] == r["expect_ok"]
                         for r in rows)
                     and decoded is not None
                     and decoded["mint"]
                         == chain.b58encode(mint_pubkey)
                     and decoded["owner"] == payer.address
                     and decoded["amount"] == 0
                     and decoded["state"] == 1
                     and (value or {}).get("owner")
                         == token_program_id
                     and snapshots[0] == snapshots[1]
                         == snapshots[2]
                     and account_data == expected_bytes,
    })
    return leg


# --- pinned Associated Token RecoverNested leg --------------------
# A nested ATA is an ATA whose owner is another ATA: tokens
# sent there cannot move by any key signature, because the
# owner is a PDA of the ATA program. RecoverNested (data
# [2]) is the recovery path: the program re-derives all
# three ATA addresses from the wallet and the two mints,
# then CPIs into the token program to transfer the full
# nested balance to the wallet's ATA for the nested mint
# and close the nested account to the wallet, signing both
# CPIs with the owner ATA's PDA seeds. The wallet account
# is writable (it receives the rent); the program also
# requires the wallet's signature, so each case is signed
# by the wallet it names, with a separate fee payer.
# Amounts are chosen so the destination's final balance
# proves addition onto a pre-existing balance, not an
# overwrite, and the owner ATA's own balance proves the
# recovery does not touch it.
RECOVER_OWNER_AMOUNT = 111
RECOVER_NESTED_AMOUNT = 424_242
RECOVER_DESTINATION_AMOUNT = 7


def recover_nested_instruction(nested, nested_mint,
                               destination, owner_ata,
                               owner_mint, wallet,
                               token_program_id=
                               behavior.TOKEN_PROGRAM_ID,
                               wallet_signer=True):
    """RecoverNested instruction tuple. Pure. Account
    order and flags are the program's interface: nested
    ATA, nested mint, destination ATA, owner ATA, owner
    mint, wallet, token program."""
    return (chain.b58decode(ATA_PROGRAM_ID),
            [(nested, False, True),
             (nested_mint, False, False),
             (destination, False, True),
             (owner_ata, False, False),
             (owner_mint, False, False),
             (wallet, wallet_signer, True),
             (chain.b58decode(token_program_id),
              False, False)],
            b"\x02")


def recover_nested_cases(
        addresses,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """(label, instruction, expect_ok, reason, signer)
    rows. Pure. signer names the wallet key that signs
    the case ("mallory" only where mallory is the named
    wallet), so a refusal is the derivation mismatch,
    not a missing wallet signature.

    addresses maps nested/nested_mint/destination/
    owner_ata/owner_mint/wallet/mallory to pubkeys. Each
    derivation refusal changes exactly one account from
    the correct instruction, so the refusal is
    attributable to that one derivation mismatch; the
    unsigned refusal changes none and drops only the
    wallet's signer flag, and the wrong-token-program
    refusal changes only the token program account to
    the other pinned token program, under which none of
    the three ATA addresses derive (the token program
    is a derivation seed). The correct instruction runs
    last because it closes the nested account."""
    wrong_token_program_id = (
        behavior.TOKEN_PROGRAM_ID
        if token_program_id
        == behavior.TOKEN_2022_PROGRAM_ID
        else behavior.TOKEN_2022_PROGRAM_ID)
    base = {role: addresses[role] for role in (
        "nested", "nested_mint", "destination", "owner_ata",
        "owner_mint", "wallet")}
    rows = []
    for label, override, reason in (
            ("recover-wrong-wallet",
             {"wallet": addresses["mallory"]},
             "destination and owner ATA do not derive "
             "from this wallet"),
            ("recover-wrong-destination",
             {"destination": addresses["owner_ata"]},
             "destination is not the wallet's ATA for "
             "the nested mint"),
            ("recover-wrong-owner-mint",
             {"owner_mint": addresses["nested_mint"]},
             "owner ATA does not derive from the wallet "
             "and this mint"),
            ("recover-wrong-nested-mint",
             {"nested_mint": addresses["owner_mint"]},
             "nested and destination ATAs do not derive "
             "for this mint")):
        signer = ("mallory" if label == "recover-wrong-wallet"
                  else "wallet")
        rows.append((label,
                     recover_nested_instruction(
                         **{**base, **override},
                         token_program_id=token_program_id),
                     False, reason, signer))
    rows.append(("recover-unsigned-wallet",
                 recover_nested_instruction(
                     **base,
                     token_program_id=token_program_id,
                     wallet_signer=False),
                 False, "the wallet must sign the recovery",
                 "none"))
    rows.append(("recover-wrong-token-program",
                 recover_nested_instruction(
                     **base,
                     token_program_id=wrong_token_program_id),
                 False,
                 "the ATA addresses do not derive under "
                 "the other token program",
                 "wallet"))
    rows.append(("recover-nested",
                 recover_nested_instruction(
                     **base,
                     token_program_id=token_program_id),
                 True, None, "wallet"))
    return rows


def _recover_nested_leg(
        url, payer,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Recover a funded nested ATA on the validator.

    Setup creates two mints and three ATAs through the
    pinned programs (owner ATA for the wallet, nested ATA
    owned by the owner ATA, destination ATA for the
    wallet), funds each with a distinct modeled balance,
    then runs recover_nested_cases signed by the fee
    payer plus the wallet each case names. Bytes and lamports of the nested,
    destination, and owner accounts plus the wallet's
    lamports are read back after every case: refusals
    must leave the snapshot identical, and the recovery
    must close the nested account, add its full balance
    to the destination's exact modeled bytes, leave the
    owner ATA byte-identical, and move the nested rent
    to the wallet. Run for both pinned token programs:
    the Token-2022 accounts carry the 5-byte
    ImmutableOwner tail (170 bytes), modeled exactly.
    Both mints are extension-free; a destination created
    by the recovery itself and a zero-balance nested
    account are not exercised."""
    ata_key = chain.b58decode(ATA_PROGRAM_ID)
    token_key = chain.b58decode(token_program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    # Distinct throwaway keys per token program, so the
    # Token-2022 mints are not the SPL leg's mint accounts
    # (those are already owned by SPL Token). The SPL
    # names are unchanged from the first RecoverNested
    # leg, so its addresses are too.
    suffix = "-2022" if is_2022 else ""

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-recover-nested{suffix}-{name}".encode()
        ).digest())

    wallet = throwaway("wallet")
    mallory = throwaway("mallory")
    mint_kps = {"owner_mint": throwaway("owner-mint"),
                "nested_mint": throwaway("nested-mint")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    send_step("fund-wallet", [payer], [(
        system_key,
        [(payer.pubkey, True, True),
         (wallet.pubkey, False, True)],
        struct.pack("<IQ", 2, 1_000_000))])
    for role, kp in mint_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [behavior.MINT_LEN])
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, behavior.MINT_LEN)
            + token_key)])
        send_step(f"initialize-{role}", [payer], [(
            token_key, [(kp.pubkey, False, True)],
            bytes([20, behavior.DECIMALS]) + payer.pubkey
            + b"\x00")])
    owner_mint = mint_kps["owner_mint"].pubkey
    nested_mint = mint_kps["nested_mint"].pubkey
    owner_ata, _bump = ata_address(
        wallet.pubkey, owner_mint, token_program_id)
    nested, _bump = ata_address(
        owner_ata, nested_mint, token_program_id)
    destination, _bump = ata_address(
        wallet.pubkey, nested_mint, token_program_id)
    for step, address, owner, mint in (
            ("create-owner-ata", owner_ata, wallet.pubkey,
             owner_mint),
            ("create-nested-ata", nested, owner_ata,
             nested_mint),
            ("create-destination-ata", destination,
             wallet.pubkey, nested_mint)):
        send_step(step, [payer], [(
            ata_key,
            [(payer.pubkey, True, True),
             (address, False, True),
             (owner, False, False),
             (mint, False, False),
             (system_key, False, False),
             (token_key, False, False)],
            b"\x00")])
    for step, mint, dest, amount in (
            ("mint-owner-amount", owner_mint, owner_ata,
             RECOVER_OWNER_AMOUNT),
            ("mint-nested-amount", nested_mint, nested,
             RECOVER_NESTED_AMOUNT),
            ("mint-destination-amount", nested_mint,
             destination, RECOVER_DESTINATION_AMOUNT)):
        send_step(step, [payer], [(
            token_key,
            [(mint, False, True), (dest, False, True),
             (payer.pubkey, True, False)],
            bytes([7]) + struct.pack("<Q", amount))])

    # Exact modeled account bytes: the 165-byte base
    # account, plus for Token-2022 the ImmutableOwner
    # tail the ATA program initializes (account type 2,
    # TLV type 7, length 0), as in the ATA leg.
    expected_tail = (bytes([2]) + struct.pack("<HH", 7, 0)
                     if is_2022 else b"")

    def modeled(mint, owner, amount):
        return behavior.encode_account({
            "initialized": True, "mint": mint, "owner": owner,
            "amount": amount, "delegate": None, "state": 1,
            "is_native": None, "delegated_amount": 0,
            "close_authority": None}) + expected_tail

    expected_before = {
        "nested": modeled(nested_mint, owner_ata,
                          RECOVER_NESTED_AMOUNT),
        "destination": modeled(
            nested_mint, wallet.pubkey,
            RECOVER_DESTINATION_AMOUNT),
        "owner_ata": modeled(owner_mint, wallet.pubkey,
                             RECOVER_OWNER_AMOUNT),
    }
    expected_destination_after = modeled(
        nested_mint, wallet.pubkey,
        RECOVER_DESTINATION_AMOUNT + RECOVER_NESTED_AMOUNT)
    watched = {"nested": nested, "destination": destination,
               "owner_ata": owner_ata, "wallet": wallet.pubkey}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    before = snapshot()
    pre_state_match = all(
        before[role][1] == expected_before[role]
        for role in expected_before)
    addresses = {
        "nested": nested, "nested_mint": nested_mint,
        "destination": destination, "owner_ata": owner_ata,
        "owner_mint": owner_mint, "wallet": wallet.pubkey,
        "mallory": mallory.pubkey}
    rows = []
    signer_kps = {"wallet": wallet, "mallory": mallory}
    for label, instruction, expect_ok, reason, signer in \
            recover_nested_cases(addresses,
                                 token_program_id):
        signers = [payer] if signer == "none" else \
            [payer, signer_kps[signer]]
        sig, status = _send(url, payer, signers,
                            [instruction])
        err = status.get("err")
        after = snapshot()
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "signer": signer,
            "unchanged": after == before,
            "evidence": _tx_evidence(url, sig),
        })
        if expect_ok:
            final = after
    success = rows[-1]
    cpi = success["evidence"]["cpi"]
    nested_lamports_before = before["nested"][0]
    wallet_delta = final["wallet"][0] - before["wallet"][0]
    destination_after = final["destination"][1]
    leg = {
        "note": "pinned Associated Token and "
                + ("Token-2022" if is_2022 else "SPL Token")
                + " bytes preloaded at their canonical "
                "ids, as in the ATA legs; the nested "
                "account's owner is the owner ATA (a PDA), "
                "so only RecoverNested can move its "
                "balance. The wallet signs every case it "
                "is named in and the fee payer is a "
                "separate key; the ATA program signs the "
                "transfer and close CPIs with the owner "
                "ATA's PDA seeds. Both mints are "
                "extension-free; a destination created by "
                "the recovery itself and a zero-balance "
                "nested account are not exercised; "
                "not an audit",
        "token_program_id": token_program_id,
        "account_data_len": behavior.ACCOUNT_LEN
                            + len(expected_tail),
        "extension_tail_hex": expected_tail.hex(),
        "wallet": wallet.address,
        "wallet_signed": True,
        "owner_mint": chain.b58encode(owner_mint),
        "nested_mint": chain.b58encode(nested_mint),
        "owner_ata": chain.b58encode(owner_ata),
        "nested_ata": chain.b58encode(nested),
        "destination_ata": chain.b58encode(destination),
        "owner_amount": RECOVER_OWNER_AMOUNT,
        "nested_amount": RECOVER_NESTED_AMOUNT,
        "destination_amount_before":
            RECOVER_DESTINATION_AMOUNT,
        "destination_amount_after":
            RECOVER_DESTINATION_AMOUNT
            + RECOVER_NESTED_AMOUNT,
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "nested_closed": final["nested"] == (0, None),
        "nested_lamports_before": nested_lamports_before,
        "wallet_lamports_delta": wallet_delta,
        "destination_bytes_match":
            destination_after == expected_destination_after,
        "destination_decoded": behavior.decode_account(
            destination_after) if destination_after else None,
        "owner_ata_unchanged":
            final["owner_ata"] == before["owner_ata"]
            and final["owner_ata"][1]
            == expected_before["owner_ata"],
        "cpi_max_depth": cpi["max_depth"],
        "cpi_inner_program_ids": cpi["inner_program_ids"],
        "inner_instruction_count":
            success["evidence"]["inner_instruction_count"],
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                for r in rows)
        and all(r["unchanged"] for r in rows[:-1])
        and not success["unchanged"]
        and leg["nested_closed"]
        and wallet_delta == nested_lamports_before > 0
        and leg["destination_bytes_match"]
        and leg["owner_ata_unchanged"]
        and cpi["max_depth"] == 2
        and cpi["inner_program_ids"] == [token_program_id]
        and leg["inner_instruction_count"] == 2)
    return leg


# --- pinned token multisig authority legs -------------------------
# A token account whose owner is a multisig account can
# only move under that multisig: the token program reads
# the 355-byte multisig state (u8 threshold m, u8 member
# count n, u8 initialized, then 11 signer slots of 32
# bytes, unused slots zero) and counts how many distinct
# members signed the instruction. InitializeMultisig2
# (data [19, m], no rent sysvar) writes that state; the
# member accounts it lists need not sign the
# initialization. The sampled authority path is
# TransferChecked out of a multisig-owned source: one
# member, a member plus a nonmember, a second member
# listed but unsigned, and one member listed twice must
# all fall short of the 2-of-3 threshold, and a wrong
# authority account must be refused even with two
# members signing, because the authority account is not
# the source's owner. Two different member pairs then
# succeed, so no single member is required either. A
# second, 4-of-3 multisig pins the threshold check
# itself: a zero threshold is refused, but a threshold
# above the member count is not -- the account
# initializes with m=4, n=3 modeled byte for byte, and
# its source cannot move with all three members
# signing, nor with a duplicate listing padding the
# signer entries to four. Funds sent to such a source
# have no sampled way out; that is the pinned bytes'
# behavior, stated as observed, not as a claim about
# other versions.
MULTISIG_LEN = 355
MULTISIG_MAX_SIGNERS = 11
MULTISIG_M = 2
MULTISIG_OVER_M = 4
MULTISIG_SRC_AMOUNT = 1_000_000
MULTISIG_OVER_SRC_AMOUNT = 555_555
MULTISIG_DST_AMOUNT_BEFORE = 7
MULTISIG_REFUSAL_AMOUNT = 111_111
MULTISIG_FIRST_AMOUNT = 123_457
MULTISIG_SECOND_AMOUNT = 234_569


def multisig_bytes(m, members, initialized=True):
    """Exact modeled multisig account bytes. Pure."""
    if not initialized:
        return bytes(MULTISIG_LEN)
    return (bytes([m, len(members), 1])
            + b"".join(members)
            + bytes(32 * (MULTISIG_MAX_SIGNERS
                          - len(members))))


def multisig_decode(data):
    """Decoded multisig header and member slots. Pure."""
    if not data or len(data) != MULTISIG_LEN:
        return None
    return {
        "m": data[0], "n": data[1],
        "initialized": bool(data[2]),
        "members": [chain.b58encode(
            data[3 + 32 * i:3 + 32 * (i + 1)])
            for i in range(data[1])],
    }


def initialize_multisig_instruction(
        multisig, members, m,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """InitializeMultisig2 instruction tuple. Pure. The
    listed members are readonly non-signers: naming a
    member does not require its signature."""
    return (chain.b58decode(token_program_id),
            [(multisig, False, True)]
            + [(member, False, False) for member in members],
            bytes([19, m]))


def multisig_transfer_instruction(
        src, mint, dst, authority, signer_accounts, amount,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """TransferChecked instruction tuple. Pure.
    signer_accounts is [(pubkey, signer)] in the order
    the accounts are listed after the authority; a listed
    account with signer False is present but unsigned,
    and the same pubkey may be listed twice."""
    return (chain.b58decode(token_program_id),
            [(src, False, True), (mint, False, False),
             (dst, False, True), (authority, False, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([12]) + struct.pack("<Q", amount)
            + bytes([behavior.DECIMALS]))


def multisig_cases(
        addresses,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. signers names the member/nonmember
    roles that actually sign the transaction (the fee
    payer always signs separately); model is the exact
    state after the case: whether each multisig is
    initialized and the source, over-threshold source,
    and destination amounts. Each refusal differs from a
    succeeding instruction in one respect -- threshold,
    repetition, signer set, or authority account -- so
    the refusal is attributable to that one difference.
    The one case expected to succeed against intuition
    is the 4-of-3 initialization: the pinned bytes
    accept a threshold above the member count, and the
    two refusals after it show the resulting source
    cannot move."""
    members = [addresses[role] for role in
               ("member_a", "member_b", "member_c")]
    src, mint, dst = (addresses["src"], addresses["mint"],
                      addresses["dst"])
    multisig = addresses["multisig"]
    over_multisig = addresses["over_multisig"]
    over_src = addresses["over_src"]
    mallory = addresses["mallory"]
    before = {"multisig_initialized": False,
              "over_multisig_initialized": False,
              "src_amount": MULTISIG_SRC_AMOUNT,
              "over_src_amount": MULTISIG_OVER_SRC_AMOUNT,
              "dst_amount": MULTISIG_DST_AMOUNT_BEFORE}
    over_live = {**before,
                 "over_multisig_initialized": True}
    live = {**over_live, "multisig_initialized": True}
    after_first = {
        **live,
        "src_amount": MULTISIG_SRC_AMOUNT
                      - MULTISIG_FIRST_AMOUNT,
        "dst_amount": MULTISIG_DST_AMOUNT_BEFORE
                      + MULTISIG_FIRST_AMOUNT}
    after_second = {
        **after_first,
        "src_amount": after_first["src_amount"]
                      - MULTISIG_SECOND_AMOUNT,
        "dst_amount": after_first["dst_amount"]
                      + MULTISIG_SECOND_AMOUNT}

    def transfer(source, authority, signer_accounts, amount):
        return multisig_transfer_instruction(
            source, mint, dst, authority, signer_accounts,
            amount, token_program_id)

    a, b, c = members
    return [
        ("initialize-multisig-threshold-zero",
         initialize_multisig_instruction(
             multisig, members, 0, token_program_id),
         False, "a zero threshold is refused",
         (), before),
        ("initialize-multisig-threshold-above-members",
         initialize_multisig_instruction(
             over_multisig, members, MULTISIG_OVER_M,
             token_program_id),
         True, None, (), over_live),
        ("transfer-over-threshold-all-members",
         transfer(over_src, over_multisig,
                  [(a, True), (b, True), (c, True)],
                  MULTISIG_REFUSAL_AMOUNT),
         False, "all three members still fall short of "
                "the 4-of-3 threshold",
         ("member_a", "member_b", "member_c"), over_live),
        ("transfer-over-threshold-duplicate-member",
         transfer(over_src, over_multisig,
                  [(a, True), (a, True), (b, True),
                   (c, True)],
                  MULTISIG_REFUSAL_AMOUNT),
         False, "a duplicate listing does not pad three "
                "distinct members to four",
         ("member_a", "member_b", "member_c"), over_live),
        ("initialize-multisig",
         initialize_multisig_instruction(
             multisig, members, MULTISIG_M,
             token_program_id),
         True, None, (), live),
        ("reinitialize-multisig",
         initialize_multisig_instruction(
             multisig, members, MULTISIG_M,
             token_program_id),
         False, "multisig is already initialized",
         (), live),
        ("transfer-one-member",
         transfer(src, multisig, [(a, True)],
                  MULTISIG_REFUSAL_AMOUNT),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), live),
        ("transfer-member-and-nonmember",
         transfer(src, multisig,
                  [(a, True), (mallory, True)],
                  MULTISIG_REFUSAL_AMOUNT),
         False, "a nonmember signature does not count "
                "toward the threshold",
         ("member_a", "mallory"), live),
        ("transfer-unsigned-second-member",
         transfer(src, multisig, [(a, True), (b, False)],
                  MULTISIG_REFUSAL_AMOUNT),
         False, "a listed member who does not sign does "
                "not count toward the threshold",
         ("member_a",), live),
        ("transfer-duplicate-member",
         transfer(src, multisig, [(a, True), (a, True)],
                  MULTISIG_REFUSAL_AMOUNT),
         False, "one member listed twice is still one "
                "distinct member",
         ("member_a",), live),
        ("transfer-wrong-authority",
         transfer(src, mallory, [(a, True), (b, True)],
                  MULTISIG_REFUSAL_AMOUNT),
         False, "the authority account is not the "
                "source account's owner",
         ("member_a", "member_b"), live),
        ("transfer-two-members",
         transfer(src, multisig, [(a, True), (b, True)],
                  MULTISIG_FIRST_AMOUNT),
         True, None, ("member_a", "member_b"), after_first),
        ("transfer-other-two-members",
         transfer(src, multisig, [(b, True), (c, True)],
                  MULTISIG_SECOND_AMOUNT),
         True, None, ("member_b", "member_c"),
         after_second),
    ]


def _multisig_leg(url, payer,
                  token_program_id=behavior.TOKEN_PROGRAM_ID):
    """2-of-3 multisig authority on the validator.

    Setup creates an extension-free mint, two 355-byte
    multisig accounts (left uninitialized for the cases:
    the 2-of-3 and the 4-of-3), a source token account
    owned by each, and a destination owned by a separate
    throwaway, and funds both sources and the destination
    with distinct modeled balances. The multisig_cases
    sequence then runs as signed transactions with the
    validator payer as fee payer and mint authority;
    bytes and lamports of both multisigs, both sources,
    and the destination are read back after every case
    and compared to the exact modeled state, refusals
    included. Run for both pinned token programs; the
    plain (non-ATA) token accounts are 165 bytes under
    each, since neither mint carries extensions.
    InitializeMultisig2 only; multisig as mint/freeze
    and delegate/close authority are the next legs."""
    token_key = chain.b58decode(token_program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    suffix = "-2022" if is_2022 else ""

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig{suffix}-{name}".encode()
        ).digest())

    member_kps = {role: throwaway(role) for role in
                  ("member_a", "member_b", "member_c")}
    mallory = throwaway("mallory")
    dst_owner = throwaway("destination-owner")
    account_kps = {
        role: throwaway(role.replace("_", "-"))
        for role in ("mint", "multisig", "over_multisig",
                     "src", "over_src", "dst")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"mint": behavior.MINT_LEN,
              "multisig": MULTISIG_LEN,
              "over_multisig": MULTISIG_LEN,
              "src": behavior.ACCOUNT_LEN,
              "over_src": behavior.ACCOUNT_LEN,
              "dst": behavior.ACCOUNT_LEN}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, spaces[role])
            + token_key)])
    mint = account_kps["mint"].pubkey
    multisig = account_kps["multisig"].pubkey
    over_multisig = account_kps["over_multisig"].pubkey
    src = account_kps["src"].pubkey
    over_src = account_kps["over_src"].pubkey
    dst = account_kps["dst"].pubkey
    send_step("initialize-mint", [payer], [(
        token_key, [(mint, False, True)],
        bytes([20, behavior.DECIMALS]) + payer.pubkey
        + b"\x00")])
    for step, account, owner in (
            ("initialize-src", src, multisig),
            ("initialize-over-src", over_src, over_multisig),
            ("initialize-dst", dst, dst_owner.pubkey)):
        send_step(step, [payer], [(
            token_key,
            [(account, False, True), (mint, False, False)],
            bytes([18]) + owner)])
    for step, dest, amount in (
            ("mint-src-amount", src, MULTISIG_SRC_AMOUNT),
            ("mint-over-src-amount", over_src,
             MULTISIG_OVER_SRC_AMOUNT),
            ("mint-dst-amount", dst,
             MULTISIG_DST_AMOUNT_BEFORE)):
        send_step(step, [payer], [(
            token_key,
            [(mint, False, True), (dest, False, True),
             (payer.pubkey, True, False)],
            bytes([7]) + struct.pack("<Q", amount))])

    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]

    def modeled_account(owner, amount):
        return behavior.encode_account({
            "initialized": True, "mint": mint,
            "owner": owner, "amount": amount,
            "delegate": None, "state": 1, "is_native": None,
            "delegated_amount": 0, "close_authority": None})

    def modeled_state(model):
        return {
            "multisig": multisig_bytes(
                MULTISIG_M, members,
                initialized=model["multisig_initialized"]),
            "over_multisig": multisig_bytes(
                MULTISIG_OVER_M, members,
                initialized=model[
                    "over_multisig_initialized"]),
            "src": modeled_account(multisig,
                                   model["src_amount"]),
            "over_src": modeled_account(
                over_multisig, model["over_src_amount"]),
            "dst": modeled_account(dst_owner.pubkey,
                                   model["dst_amount"]),
        }

    watched = {"multisig": multisig,
               "over_multisig": over_multisig,
               "src": src, "over_src": over_src, "dst": dst}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    addresses = {
        "multisig": multisig, "over_multisig": over_multisig,
        "mint": mint, "src": src, "over_src": over_src,
        "dst": dst, "mallory": mallory.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    signer_kps = {**member_kps, "mallory": mallory}
    previous = snapshot()
    pre_model = {"multisig_initialized": False,
                 "over_multisig_initialized": False,
                 "src_amount": MULTISIG_SRC_AMOUNT,
                 "over_src_amount": MULTISIG_OVER_SRC_AMOUNT,
                 "dst_amount": MULTISIG_DST_AMOUNT_BEFORE}
    pre_state_match = all(
        previous[role][1] == modeled_state(pre_model)[role]
        for role in watched)
    rows = []
    for label, instruction, expect_ok, reason, signers, \
            model in multisig_cases(addresses,
                                    token_program_id):
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
    final = previous
    final_model = rows[-1]["model"]
    leg = {
        "note": "pinned "
                + ("Token-2022" if is_2022 else "SPL Token")
                + " bytes preloaded at its canonical id, "
                "as in the token legs; the source account's "
                "owner is a 2-of-3 multisig account, so "
                "TransferChecked needs two distinct member "
                "signatures, and a second source is owned "
                "by a 4-of-3 multisig the pinned bytes "
                "initialize without refusing the threshold "
                "above the member count, leaving that "
                "source unable to move with all members "
                "signing. The fee payer is a separate "
                "key and signs no case as a member. "
                "InitializeMultisig2 only; other member "
                "counts and mints carrying extensions "
                "are not exercised; not an audit",
        "token_program_id": token_program_id,
        "multisig_len": MULTISIG_LEN,
        "multisig_m": MULTISIG_M,
        "multisig_n": len(members),
        "members": [chain.b58encode(m) for m in members],
        "multisig_account": chain.b58encode(multisig),
        "over_multisig_m": MULTISIG_OVER_M,
        "over_multisig_n": len(members),
        "over_multisig_account":
            chain.b58encode(over_multisig),
        "mint": chain.b58encode(mint),
        "src": chain.b58encode(src),
        "over_src": chain.b58encode(over_src),
        "dst": chain.b58encode(dst),
        "src_owner": chain.b58encode(multisig),
        "over_src_owner": chain.b58encode(over_multisig),
        "src_amount_before": MULTISIG_SRC_AMOUNT,
        "over_src_amount": MULTISIG_OVER_SRC_AMOUNT,
        "dst_amount_before": MULTISIG_DST_AMOUNT_BEFORE,
        "first_amount": MULTISIG_FIRST_AMOUNT,
        "second_amount": MULTISIG_SECOND_AMOUNT,
        "src_amount_after": final_model["src_amount"],
        "dst_amount_after": final_model["dst_amount"],
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "multisig_bytes_match":
            final["multisig"][1]
            == multisig_bytes(MULTISIG_M, members),
        "over_multisig_bytes_match":
            final["over_multisig"][1]
            == multisig_bytes(MULTISIG_OVER_M, members),
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "over_multisig_decoded":
            multisig_decode(final["over_multisig"][1]),
        "src_bytes_match":
            final["src"][1] == modeled_state(final_model)["src"],
        "over_src_bytes_match":
            final["over_src"][1]
            == modeled_state(final_model)["over_src"],
        "dst_bytes_match":
            final["dst"][1] == modeled_state(final_model)["dst"],
        "src_decoded": behavior.decode_account(final["src"][1])
                       if final["src"][1] else None,
        "over_src_decoded":
            behavior.decode_account(final["over_src"][1])
            if final["over_src"][1] else None,
        "dst_decoded": behavior.decode_account(final["dst"][1])
                       if final["dst"][1] else None,
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["expect_ok"])
        and all(not r["unchanged"] for r in rows
                if r["expect_ok"])
        and leg["multisig_bytes_match"]
        and leg["over_multisig_bytes_match"]
        and leg["src_bytes_match"]
        and leg["over_src_bytes_match"]
        and leg["dst_bytes_match"])
    return leg


# --- pinned token multisig mint/freeze authority legs -------------
# The same 2-of-3 multisig account, named as a mint's
# mint authority and freeze authority instead of as a
# token account's owner. The token program validates
# the authority account the same way in each sampled
# instruction -- MintTo, FreezeAccount, ThawAccount,
# and SetAuthority (mint authority) -- counting
# distinct member signatures against the threshold
# stored in the multisig account. The two authorities
# are separate fields: rotating the mint authority to
# a single key leaves the freeze authority with the
# multisig, sampled by freezing and thawing again
# after the rotation, and the former multisig is then
# refused as a mint authority even with two members
# signing, because it is no longer the named
# authority. Refusals leave the multisig, mint,
# source, and destination bytes and lamports
# unchanged; the exact modeled bytes are compared
# after every case.
MULTISIG_AUTHORITY_REFUSAL_AMOUNT = 111_111
MULTISIG_AUTHORITY_FIRST_MINT = 500_000
MULTISIG_AUTHORITY_SECOND_MINT = 250_000
MULTISIG_AUTHORITY_ROTATED_MINT = 60_000


def multisig_mint_instruction(
        mint, dst, authority, signer_accounts, amount,
        token_program_id=behavior.TOKEN_PROGRAM_ID,
        authority_signer=False):
    """MintTo instruction tuple. Pure. signer_accounts
    is [(pubkey, signer)] listed after the authority,
    as in multisig_transfer_instruction;
    authority_signer flags the authority account
    itself as a signer, the single-key form."""
    return (chain.b58decode(token_program_id),
            [(mint, False, True), (dst, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([7]) + struct.pack("<Q", amount))


def multisig_freeze_instruction(
        account, mint, authority, signer_accounts,
        token_program_id=behavior.TOKEN_PROGRAM_ID,
        thaw=False, authority_signer=False):
    """FreezeAccount (thaw=False) or ThawAccount
    instruction tuple. Pure. authority_signer is the
    single-key form."""
    return (chain.b58decode(token_program_id),
            [(account, False, True), (mint, False, False),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([11 if thaw else 10]))


def multisig_set_mint_authority_instruction(
        mint, authority, signer_accounts, new_authority,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """SetAuthority (authority type 0, mint tokens)
    instruction tuple. Pure. The new authority is a
    one-byte COption tag plus the pubkey in the
    instruction data."""
    return (chain.b58decode(token_program_id),
            [(mint, False, True), (authority, False, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([6, 0, 1]) + new_authority)


def multisig_authority_cases(
        addresses,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. The multisig is already
    initialized 2-of-3 and is both the mint and freeze
    authority before the first case; model is the
    exact state after the case: supply, source and
    destination amounts, source state (1 initialized,
    2 frozen), and which key holds the mint authority
    (the freeze authority stays with the multisig in
    every model). Each refusal differs from a
    succeeding instruction in one respect -- signer
    set, repetition, frozen state, or a rotated
    authority -- so the refusal is attributable to
    that one difference."""
    members = [addresses[role] for role in
               ("member_a", "member_b", "member_c")]
    a, b, c = members
    multisig = addresses["multisig"]
    mint, src, dst = (addresses["mint"], addresses["src"],
                      addresses["dst"])
    mallory = addresses["mallory"]
    holder = addresses["holder"]
    new_authority = addresses["new_authority"]
    before = {"supply": 0, "src_amount": 0,
              "dst_amount": 0, "src_state": 1,
              "mint_authority": "multisig",
              "freeze_authority": "multisig"}
    after_first = {
        **before,
        "supply": MULTISIG_AUTHORITY_FIRST_MINT,
        "src_amount": MULTISIG_AUTHORITY_FIRST_MINT}
    after_second = {
        **after_first,
        "supply": (MULTISIG_AUTHORITY_FIRST_MINT
                   + MULTISIG_AUTHORITY_SECOND_MINT),
        "src_amount": (MULTISIG_AUTHORITY_FIRST_MINT
                       + MULTISIG_AUTHORITY_SECOND_MINT)}
    frozen = {**after_second, "src_state": 2}
    rotated = {**after_second,
               "mint_authority": "new_authority"}
    after_rotated_mint = {
        **rotated,
        "supply": (rotated["supply"]
                   + MULTISIG_AUTHORITY_ROTATED_MINT),
        "src_amount": (rotated["src_amount"]
                       + MULTISIG_AUTHORITY_ROTATED_MINT)}
    frozen_after_rotation = {**after_rotated_mint,
                             "src_state": 2}

    def mint_to(authority, signer_accounts, amount,
                authority_signer=False):
        return multisig_mint_instruction(
            mint, src, authority, signer_accounts, amount,
            token_program_id,
            authority_signer=authority_signer)

    def freeze(signer_accounts, thaw=False):
        return multisig_freeze_instruction(
            src, mint, multisig, signer_accounts,
            token_program_id, thaw=thaw)

    def rotate(signer_accounts):
        return multisig_set_mint_authority_instruction(
            mint, multisig, signer_accounts,
            new_authority, token_program_id)

    refusal = MULTISIG_AUTHORITY_REFUSAL_AMOUNT
    return [
        ("mint-one-member",
         mint_to(multisig, [(a, True)], refusal),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), before),
        ("mint-member-and-nonmember",
         mint_to(multisig, [(a, True), (mallory, True)],
                 refusal),
         False, "a nonmember signature does not count "
                "toward the threshold",
         ("member_a", "mallory"), before),
        ("mint-duplicate-member",
         mint_to(multisig, [(a, True), (a, True)], refusal),
         False, "one member listed twice is still one "
                "distinct member",
         ("member_a",), before),
        ("mint-two-members",
         mint_to(multisig, [(a, True), (b, True)],
                 MULTISIG_AUTHORITY_FIRST_MINT),
         True, None, ("member_a", "member_b"), after_first),
        ("mint-other-two-members",
         mint_to(multisig, [(b, True), (c, True)],
                 MULTISIG_AUTHORITY_SECOND_MINT),
         True, None, ("member_b", "member_c"),
         after_second),
        ("freeze-one-member",
         freeze([(a, True)]),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), after_second),
        ("freeze-two-members",
         freeze([(a, True), (c, True)]),
         True, None, ("member_a", "member_c"), frozen),
        ("transfer-from-frozen",
         multisig_transfer_instruction(
             src, mint, dst, holder, [(holder, True)], 1,
             token_program_id),
         False, "the source account is frozen",
         ("holder",), frozen),
        ("thaw-one-member",
         freeze([(b, True)], thaw=True),
         False, "one member is below the 2-of-3 threshold",
         ("member_b",), frozen),
        ("thaw-two-members",
         freeze([(a, True), (b, True)], thaw=True),
         True, None, ("member_a", "member_b"),
         after_second),
        ("set-mint-authority-one-member",
         rotate([(c, True)]),
         False, "one member is below the 2-of-3 threshold",
         ("member_c",), after_second),
        ("set-mint-authority-two-members",
         rotate([(a, True), (c, True)]),
         True, None, ("member_a", "member_c"), rotated),
        ("mint-by-former-multisig",
         mint_to(multisig, [(a, True), (b, True)], refusal),
         False, "the multisig is no longer the mint "
                "authority",
         ("member_a", "member_b"), rotated),
        ("mint-by-new-authority",
         mint_to(new_authority, [],
                 MULTISIG_AUTHORITY_ROTATED_MINT,
                 authority_signer=True),
         True, None, ("new_authority",),
         after_rotated_mint),
        ("freeze-after-mint-rotation-two-members",
         freeze([(b, True), (c, True)]),
         True, None, ("member_b", "member_c"),
         frozen_after_rotation),
        ("thaw-after-mint-rotation-two-members",
         freeze([(a, True), (c, True)], thaw=True),
         True, None, ("member_a", "member_c"),
         after_rotated_mint),
    ]


def _multisig_authority_leg(
        url, payer,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """2-of-3 multisig as mint and freeze authority on
    the validator.

    Setup creates a 355-byte multisig account, an
    extension-free mint, and source/destination token
    accounts owned by a separate holder; initializes
    the multisig 2-of-3, then the mint with the
    multisig as both mint and freeze authority, then
    both token accounts at zero. The
    multisig_authority_cases sequence then runs as
    signed transactions with the validator payer as
    fee payer only; bytes and lamports of the
    multisig, mint, source, and destination are read
    back after every case and compared to the exact
    modeled state, refusals included. Run for both
    pinned token programs; the plain (non-ATA) token
    accounts are 165 bytes under each, since the mint
    carries no extensions. Multisig as delegate/close
    authority is the next leg; rotating the freeze
    authority and clearing either authority are not
    exercised."""
    token_key = chain.b58decode(token_program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    suffix = "-2022" if is_2022 else ""

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-authority{suffix}-{name}"
            .encode()).digest())

    member_kps = {role: throwaway(role) for role in
                  ("member_a", "member_b", "member_c")}
    mallory = throwaway("mallory")
    holder = throwaway("holder")
    new_authority = throwaway("new-authority")
    account_kps = {
        role: throwaway(role)
        for role in ("multisig", "mint", "src", "dst")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"multisig": MULTISIG_LEN,
              "mint": behavior.MINT_LEN,
              "src": behavior.ACCOUNT_LEN,
              "dst": behavior.ACCOUNT_LEN}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, spaces[role])
            + token_key)])
    multisig = account_kps["multisig"].pubkey
    mint = account_kps["mint"].pubkey
    src = account_kps["src"].pubkey
    dst = account_kps["dst"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    send_step("initialize-multisig", [payer], [
        initialize_multisig_instruction(
            multisig, members, MULTISIG_M,
            token_program_id)])
    send_step("initialize-mint", [payer], [(
        token_key, [(mint, False, True)],
        bytes([20, behavior.DECIMALS]) + multisig
        + b"\x01" + multisig)])
    for step, account in (("initialize-src", src),
                          ("initialize-dst", dst)):
        send_step(step, [payer], [(
            token_key,
            [(account, False, True), (mint, False, False)],
            bytes([18]) + holder.pubkey)])

    def modeled_account(amount, state):
        return behavior.encode_account({
            "initialized": True, "mint": mint,
            "owner": holder.pubkey, "amount": amount,
            "delegate": None, "state": state,
            "is_native": None, "delegated_amount": 0,
            "close_authority": None})

    def modeled_state(model):
        mint_authority = (
            multisig
            if model["mint_authority"] == "multisig"
            else new_authority.pubkey)
        return {
            "multisig": multisig_bytes(MULTISIG_M, members),
            "mint": behavior.encode_mint({
                "initialized": True,
                "decimals": behavior.DECIMALS,
                "supply": model["supply"],
                "mint_authority": mint_authority,
                "freeze_authority": multisig}),
            "src": modeled_account(model["src_amount"],
                                   model["src_state"]),
            "dst": modeled_account(model["dst_amount"], 1),
        }

    watched = {"multisig": multisig, "mint": mint,
               "src": src, "dst": dst}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    addresses = {
        "multisig": multisig, "mint": mint, "src": src,
        "dst": dst, "mallory": mallory.pubkey,
        "holder": holder.pubkey,
        "new_authority": new_authority.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    signer_kps = {**member_kps, "mallory": mallory,
                  "holder": holder,
                  "new_authority": new_authority}
    previous = snapshot()
    pre_model = {"supply": 0, "src_amount": 0,
                 "dst_amount": 0, "src_state": 1,
                 "mint_authority": "multisig",
                 "freeze_authority": "multisig"}
    pre_state_match = all(
        previous[role][1] == modeled_state(pre_model)[role]
        for role in watched)
    rows = []
    for label, instruction, expect_ok, reason, signers, \
            model in multisig_authority_cases(
                addresses, token_program_id):
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
    final = previous
    final_model = rows[-1]["model"]
    leg = {
        "note": "pinned "
                + ("Token-2022" if is_2022 else "SPL Token")
                + " bytes preloaded at its canonical id, "
                "as in the token legs; one 2-of-3 "
                "multisig account is both the mint "
                "authority and the freeze authority, so "
                "MintTo, FreezeAccount, ThawAccount, and "
                "SetAuthority (mint authority) each need "
                "two distinct member signatures. After "
                "the mint authority rotates to a single "
                "key the former multisig cannot mint and "
                "the new authority can, while the freeze "
                "authority stays with the multisig. The "
                "fee payer is a separate key and signs "
                "no case as a member. Rotating the "
                "freeze authority, clearing either "
                "authority, and mints carrying "
                "extensions are not exercised; not an "
                "audit",
        "token_program_id": token_program_id,
        "multisig_len": MULTISIG_LEN,
        "multisig_m": MULTISIG_M,
        "multisig_n": len(members),
        "members": [chain.b58encode(m) for m in members],
        "multisig_account": chain.b58encode(multisig),
        "mint": chain.b58encode(mint),
        "src": chain.b58encode(src),
        "dst": chain.b58encode(dst),
        "src_owner": chain.b58encode(holder.pubkey),
        "dst_owner": chain.b58encode(holder.pubkey),
        "new_authority": chain.b58encode(
            new_authority.pubkey),
        "mint_authority_before": chain.b58encode(multisig),
        "mint_authority_after": chain.b58encode(
            new_authority.pubkey),
        "freeze_authority": chain.b58encode(multisig),
        "first_mint": MULTISIG_AUTHORITY_FIRST_MINT,
        "second_mint": MULTISIG_AUTHORITY_SECOND_MINT,
        "rotated_mint": MULTISIG_AUTHORITY_ROTATED_MINT,
        "supply_after": final_model["supply"],
        "src_amount_after": final_model["src_amount"],
        "dst_amount_after": final_model["dst_amount"],
        "src_state_after": final_model["src_state"],
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "multisig_bytes_match":
            final["multisig"][1]
            == multisig_bytes(MULTISIG_M, members),
        "mint_bytes_match":
            final["mint"][1]
            == modeled_state(final_model)["mint"],
        "src_bytes_match":
            final["src"][1] == modeled_state(final_model)["src"],
        "dst_bytes_match":
            final["dst"][1] == modeled_state(final_model)["dst"],
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "mint_decoded": behavior.decode_mint(final["mint"][1])
                        if final["mint"][1] else None,
        "src_decoded": behavior.decode_account(final["src"][1])
                       if final["src"][1] else None,
        "dst_decoded": behavior.decode_account(final["dst"][1])
                       if final["dst"][1] else None,
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["expect_ok"])
        and all(not r["unchanged"] for r in rows
                if r["expect_ok"])
        and leg["multisig_bytes_match"]
        and leg["mint_bytes_match"]
        and leg["src_bytes_match"]
        and leg["dst_bytes_match"])
    return leg


# --- pinned token multisig delegate/close authority legs ----------
# The same 2-of-3 multisig account, named in the two
# remaining authority fields of a token account the
# holder owns: first as delegate (Approve by the
# holder, TransferChecked under the multisig,
# Revoke by the holder), then as close authority
# (SetAuthority type 3 by the holder, CloseAccount
# under the multisig, SetAuthority type 3 under the
# multisig rotating it to a single key). The
# delegate path is capped twice over: two distinct
# members must sign, and the amount cannot exceed
# the remaining delegated amount even when the
# source balance covers it. Setting a close
# authority takes the account away from its owner
# for closing: the holder alone is refused on the
# empty account, and only the threshold (then, after
# rotation, only the new single key) can close it.
# Refusals leave the multisig, mint, source,
# destination, and rent destination bytes and
# lamports unchanged; the exact modeled bytes and
# lamports are compared after every case, the final
# close moving the source rent to the destination.
MULTISIG_DELEGATE_SRC_AMOUNT = 1_000_000
MULTISIG_DELEGATE_DST_AMOUNT_BEFORE = 7
MULTISIG_DELEGATE_APPROVED_AMOUNT = 400_000
MULTISIG_DELEGATE_REFUSAL_AMOUNT = 111_111
MULTISIG_DELEGATE_FIRST_AMOUNT = 123_457
MULTISIG_DELEGATE_SECOND_AMOUNT = 234_569


def multisig_approve_instruction(
        src, delegate, owner, amount,
        token_program_id=behavior.TOKEN_PROGRAM_ID,
        signer_accounts=(), owner_signer=True):
    """Approve instruction tuple. Pure. The delegate
    account is listed readonly and need not sign.
    Single-key form: the owner signs. Multisig-owner
    form: owner_signer False lists the multisig
    account unsigned and signer_accounts
    [(pubkey, signer)] after it, the member signers
    the threshold is counted over."""
    return (chain.b58decode(token_program_id),
            [(src, False, True), (delegate, False, False),
             (owner, owner_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([4]) + struct.pack("<Q", amount))


def multisig_revoke_instruction(
        src, owner,
        token_program_id=behavior.TOKEN_PROGRAM_ID,
        signer_accounts=(), owner_signer=True):
    """Revoke instruction tuple. Pure. Multisig-owner
    form as in multisig_approve_instruction."""
    return (chain.b58decode(token_program_id),
            [(src, False, True), (owner, owner_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([5]))


def multisig_set_close_authority_instruction(
        src, authority, signer_accounts, new_authority,
        token_program_id=behavior.TOKEN_PROGRAM_ID,
        authority_signer=False):
    """SetAuthority (authority type 3, close account)
    instruction tuple. Pure. signer_accounts is
    [(pubkey, signer)] listed after the authority;
    authority_signer flags the authority account
    itself as a signer, the single-key form."""
    return (chain.b58decode(token_program_id),
            [(src, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([6, 3, 1]) + new_authority)


def multisig_close_instruction(
        src, rent_destination, authority, signer_accounts,
        token_program_id=behavior.TOKEN_PROGRAM_ID,
        authority_signer=False):
    """CloseAccount instruction tuple. Pure."""
    return (chain.b58decode(token_program_id),
            [(src, False, True),
             (rent_destination, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([9]))


def multisig_delegate_close_cases(
        addresses,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. The multisig is already
    initialized 2-of-3; the holder owns the source
    (funded) and destination (pre-existing balance)
    and starts with no delegate and no close
    authority. Model is the exact state after the
    case: source and destination amounts, which key
    holds the delegate and close authority fields,
    the remaining delegated amount, the stale
    delegate slot bytes after Revoke (the pinned SPL
    Token bytes leave the cleared delegate pubkey in
    the slot, Token-2022 zeroes it, as in the
    behavior model), and whether the source is
    closed. Each refusal differs from a succeeding
    instruction in one respect -- signer set,
    repetition, delegated cap, revoked delegate,
    owner in place of the close authority, or a
    rotated close authority -- so the refusal is
    attributable to that one difference."""
    members = [addresses[role] for role in
               ("member_a", "member_b", "member_c")]
    a, b, c = members
    multisig = addresses["multisig"]
    mint, src, dst = (addresses["mint"], addresses["src"],
                      addresses["dst"])
    rent_destination = addresses["rent_destination"]
    mallory = addresses["mallory"]
    holder = addresses["holder"]
    new_authority = addresses["new_authority"]
    supply = (MULTISIG_DELEGATE_SRC_AMOUNT
              + MULTISIG_DELEGATE_DST_AMOUNT_BEFORE)
    before = {"supply": supply,
              "src_amount": MULTISIG_DELEGATE_SRC_AMOUNT,
              "dst_amount":
                  MULTISIG_DELEGATE_DST_AMOUNT_BEFORE,
              "delegate": None, "delegated_amount": 0,
              "delegate_stale": None,
              "close_authority": None, "src_closed": False}
    approved = {
        **before, "delegate": "multisig",
        "delegated_amount":
            MULTISIG_DELEGATE_APPROVED_AMOUNT}
    after_first = {
        **approved,
        "src_amount": (MULTISIG_DELEGATE_SRC_AMOUNT
                       - MULTISIG_DELEGATE_FIRST_AMOUNT),
        "dst_amount": (MULTISIG_DELEGATE_DST_AMOUNT_BEFORE
                       + MULTISIG_DELEGATE_FIRST_AMOUNT),
        "delegated_amount": (
            MULTISIG_DELEGATE_APPROVED_AMOUNT
            - MULTISIG_DELEGATE_FIRST_AMOUNT)}
    after_second = {
        **after_first,
        "src_amount": (after_first["src_amount"]
                       - MULTISIG_DELEGATE_SECOND_AMOUNT),
        "dst_amount": (after_first["dst_amount"]
                       + MULTISIG_DELEGATE_SECOND_AMOUNT),
        "delegated_amount": (
            after_first["delegated_amount"]
            - MULTISIG_DELEGATE_SECOND_AMOUNT)}
    revoked = {
        **after_second, "delegate": None,
        "delegated_amount": 0,
        "delegate_stale": (
            "multisig"
            if token_program_id
            == behavior.TOKEN_PROGRAM_ID else None)}
    drained = {**revoked, "src_amount": 0,
               "dst_amount": supply}
    close_set = {**drained, "close_authority": "multisig"}
    rotated = {**close_set,
               "close_authority": "new_authority"}
    closed = {**rotated, "src_closed": True}

    def delegate_transfer(signer_accounts, amount):
        return multisig_transfer_instruction(
            src, mint, dst, multisig, signer_accounts,
            amount, token_program_id)

    def close(authority, signer_accounts,
              authority_signer=False):
        return multisig_close_instruction(
            src, rent_destination, authority,
            signer_accounts, token_program_id,
            authority_signer=authority_signer)

    refusal = MULTISIG_DELEGATE_REFUSAL_AMOUNT
    return [
        ("approve-multisig-delegate",
         multisig_approve_instruction(
             src, multisig, holder,
             MULTISIG_DELEGATE_APPROVED_AMOUNT,
             token_program_id),
         True, None, ("holder",), approved),
        ("delegate-transfer-one-member",
         delegate_transfer([(a, True)], refusal),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), approved),
        ("delegate-transfer-member-and-nonmember",
         delegate_transfer(
             [(a, True), (mallory, True)], refusal),
         False, "a nonmember signature does not count "
                "toward the threshold",
         ("member_a", "mallory"), approved),
        ("delegate-transfer-duplicate-member",
         delegate_transfer([(a, True), (a, True)], refusal),
         False, "one member listed twice is still one "
                "distinct member",
         ("member_a",), approved),
        ("delegate-transfer-two-members",
         delegate_transfer(
             [(a, True), (b, True)],
             MULTISIG_DELEGATE_FIRST_AMOUNT),
         True, None, ("member_a", "member_b"), after_first),
        ("delegate-transfer-over-delegated-amount",
         delegate_transfer(
             [(b, True), (c, True)],
             after_first["delegated_amount"] + 1),
         False, "amount exceeds the remaining delegated "
                "amount, though the balance covers it",
         ("member_b", "member_c"), after_first),
        ("delegate-transfer-other-two-members",
         delegate_transfer(
             [(b, True), (c, True)],
             MULTISIG_DELEGATE_SECOND_AMOUNT),
         True, None, ("member_b", "member_c"),
         after_second),
        ("revoke-delegate-by-holder",
         multisig_revoke_instruction(
             src, holder, token_program_id),
         True, None, ("holder",), revoked),
        ("delegate-transfer-after-revoke",
         delegate_transfer([(a, True), (b, True)], refusal),
         False, "the multisig is no longer the delegate",
         ("member_a", "member_b"), revoked),
        ("transfer-all-back-by-holder",
         multisig_transfer_instruction(
             src, mint, dst, holder, [(holder, True)],
             after_second["src_amount"], token_program_id),
         True, None, ("holder",), drained),
        ("set-close-authority-by-holder",
         multisig_set_close_authority_instruction(
             src, holder, [], multisig, token_program_id,
             authority_signer=True),
         True, None, ("holder",), close_set),
        ("close-by-holder",
         close(holder, [], authority_signer=True),
         False, "the holder is no longer the close "
                "authority",
         ("holder",), close_set),
        ("close-one-member",
         close(multisig, [(a, True)]),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), close_set),
        ("close-member-and-nonmember",
         close(multisig, [(a, True), (mallory, True)]),
         False, "a nonmember signature does not count "
                "toward the threshold",
         ("member_a", "mallory"), close_set),
        ("close-duplicate-member",
         close(multisig, [(a, True), (a, True)]),
         False, "one member listed twice is still one "
                "distinct member",
         ("member_a",), close_set),
        ("set-close-authority-one-member",
         multisig_set_close_authority_instruction(
             src, multisig, [(c, True)], new_authority,
             token_program_id),
         False, "one member is below the 2-of-3 threshold",
         ("member_c",), close_set),
        ("set-close-authority-two-members",
         multisig_set_close_authority_instruction(
             src, multisig, [(a, True), (c, True)],
             new_authority, token_program_id),
         True, None, ("member_a", "member_c"), rotated),
        ("close-by-former-multisig",
         close(multisig, [(a, True), (b, True)]),
         False, "the multisig is no longer the close "
                "authority",
         ("member_a", "member_b"), rotated),
        ("close-by-new-authority",
         close(new_authority, [], authority_signer=True),
         True, None, ("new_authority",), closed),
    ]


def _multisig_delegate_close_leg(
        url, payer,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """2-of-3 multisig as delegate and close authority
    on the validator.

    Setup creates a 355-byte multisig account, an
    extension-free mint (the validator payer is mint
    authority, no freeze authority), and source and
    destination token accounts owned by a separate
    holder, funded with distinct modeled balances;
    the rent destination starts nonexistent. The
    multisig_delegate_close_cases sequence then runs
    as signed transactions with the validator payer
    as fee payer only; bytes and lamports of the
    multisig, mint, source, destination, and rent
    destination are read back after every case and
    compared to the exact modeled state, refusals
    included, the final close moving the source rent
    to the rent destination. Run for both pinned
    token programs; the plain (non-ATA) token
    accounts are 165 bytes under each, since the mint
    carries no extensions. ApproveChecked, Burn under
    a multisig delegate, and clearing the close
    authority are not exercised."""
    token_key = chain.b58decode(token_program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    suffix = "-2022" if is_2022 else ""

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-delegate-close{suffix}-{name}"
            .encode()).digest())

    member_kps = {role: throwaway(role) for role in
                  ("member_a", "member_b", "member_c")}
    mallory = throwaway("mallory")
    holder = throwaway("holder")
    new_authority = throwaway("new-authority")
    rent_destination = throwaway("rent-destination")
    account_kps = {
        role: throwaway(role)
        for role in ("multisig", "mint", "src", "dst")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"multisig": MULTISIG_LEN,
              "mint": behavior.MINT_LEN,
              "src": behavior.ACCOUNT_LEN,
              "dst": behavior.ACCOUNT_LEN}
    rents = {}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        rents[role] = rent
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, spaces[role])
            + token_key)])
    multisig = account_kps["multisig"].pubkey
    mint = account_kps["mint"].pubkey
    src = account_kps["src"].pubkey
    dst = account_kps["dst"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    send_step("initialize-multisig", [payer], [
        initialize_multisig_instruction(
            multisig, members, MULTISIG_M,
            token_program_id)])
    send_step("initialize-mint", [payer], [(
        token_key, [(mint, False, True)],
        bytes([20, behavior.DECIMALS]) + payer.pubkey
        + b"\x00")])
    for step, account in (("initialize-src", src),
                          ("initialize-dst", dst)):
        send_step(step, [payer], [(
            token_key,
            [(account, False, True), (mint, False, False)],
            bytes([18]) + holder.pubkey)])
    for step, dest, amount in (
            ("mint-src-amount", src,
             MULTISIG_DELEGATE_SRC_AMOUNT),
            ("mint-dst-amount", dst,
             MULTISIG_DELEGATE_DST_AMOUNT_BEFORE)):
        send_step(step, [payer], [(
            token_key,
            [(mint, False, True), (dest, False, True),
             (payer.pubkey, True, False)],
            bytes([7]) + struct.pack("<Q", amount))])

    def modeled_state(model):
        close_authority = {
            None: None, "multisig": multisig,
            "new_authority": new_authority.pubkey}[
                model["close_authority"]]
        return {
            "multisig": multisig_bytes(MULTISIG_M, members),
            "mint": behavior.encode_mint({
                "initialized": True,
                "decimals": behavior.DECIMALS,
                "supply": model["supply"],
                "mint_authority": payer.pubkey,
                "freeze_authority": None}),
            "src": None if model["src_closed"] else
                behavior.encode_account({
                    "initialized": True, "mint": mint,
                    "owner": holder.pubkey,
                    "amount": model["src_amount"],
                    "delegate": multisig
                        if model["delegate"] else None,
                    "delegate_stale": multisig
                        if model["delegate_stale"] else None,
                    "state": 1, "is_native": None,
                    "delegated_amount":
                        model["delegated_amount"],
                    "close_authority": close_authority}),
            "dst": behavior.encode_account({
                "initialized": True, "mint": mint,
                "owner": holder.pubkey,
                "amount": model["dst_amount"],
                "delegate": None, "state": 1,
                "is_native": None, "delegated_amount": 0,
                "close_authority": None}),
            "rent_destination":
                b"" if model["src_closed"] else None,
        }

    def modeled_lamports(model):
        return {
            "multisig": rents["multisig"],
            "mint": rents["mint"],
            "src": 0 if model["src_closed"] else rents["src"],
            "dst": rents["dst"],
            "rent_destination":
                rents["src"] if model["src_closed"] else 0,
        }

    watched = {"multisig": multisig, "mint": mint,
               "src": src, "dst": dst,
               "rent_destination": rent_destination.pubkey}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    addresses = {
        "multisig": multisig, "mint": mint, "src": src,
        "dst": dst,
        "rent_destination": rent_destination.pubkey,
        "mallory": mallory.pubkey,
        "holder": holder.pubkey,
        "new_authority": new_authority.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    signer_kps = {**member_kps, "mallory": mallory,
                  "holder": holder,
                  "new_authority": new_authority}
    previous = snapshot()
    supply = (MULTISIG_DELEGATE_SRC_AMOUNT
              + MULTISIG_DELEGATE_DST_AMOUNT_BEFORE)
    pre_model = {"supply": supply,
                 "src_amount": MULTISIG_DELEGATE_SRC_AMOUNT,
                 "dst_amount":
                     MULTISIG_DELEGATE_DST_AMOUNT_BEFORE,
                 "delegate": None, "delegated_amount": 0,
                 "delegate_stale": None,
                 "close_authority": None,
                 "src_closed": False}
    pre_state_match = all(
        previous[role]
        == (modeled_lamports(pre_model)[role],
            modeled_state(pre_model)[role])
        for role in watched)
    rows = []
    for label, instruction, expect_ok, reason, signers, \
            model in multisig_delegate_close_cases(
                addresses, token_program_id):
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        expected_lamports = modeled_lamports(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == expected_lamports[role]
                for role in watched),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
    final = previous
    final_model = rows[-1]["model"]
    leg = {
        "note": "pinned "
                + ("Token-2022" if is_2022 else "SPL Token")
                + " bytes preloaded at its canonical id, "
                "as in the token legs; one 2-of-3 "
                "multisig account is first the delegate "
                "over a holder-owned source, so "
                "TransferChecked under it needs two "
                "distinct member signatures and cannot "
                "exceed the remaining delegated amount, "
                "and after Revoke it cannot move funds "
                "at all. The holder then sets the "
                "multisig as close authority of the "
                "drained source, after which the holder "
                "alone cannot close it; two members "
                "rotate the close authority to a single "
                "key, the former multisig cannot close, "
                "and the new authority closes it, its "
                "rent landing in a separate destination. "
                "The fee payer is a separate key and "
                "signs no case as a member. "
                "ApproveChecked, Burn under a multisig "
                "delegate, clearing the close authority, "
                "and mints carrying extensions are not "
                "exercised; not an audit",
        "token_program_id": token_program_id,
        "multisig_len": MULTISIG_LEN,
        "multisig_m": MULTISIG_M,
        "multisig_n": len(members),
        "members": [chain.b58encode(m) for m in members],
        "multisig_account": chain.b58encode(multisig),
        "mint": chain.b58encode(mint),
        "src": chain.b58encode(src),
        "dst": chain.b58encode(dst),
        "src_owner": chain.b58encode(holder.pubkey),
        "dst_owner": chain.b58encode(holder.pubkey),
        "delegate_account": chain.b58encode(multisig),
        "close_authority_set_to":
            chain.b58encode(multisig),
        "close_authority_after":
            chain.b58encode(new_authority.pubkey),
        "new_authority": chain.b58encode(
            new_authority.pubkey),
        "rent_destination": chain.b58encode(
            rent_destination.pubkey),
        "approved_amount":
            MULTISIG_DELEGATE_APPROVED_AMOUNT,
        "first_amount": MULTISIG_DELEGATE_FIRST_AMOUNT,
        "second_amount": MULTISIG_DELEGATE_SECOND_AMOUNT,
        "src_amount_before": MULTISIG_DELEGATE_SRC_AMOUNT,
        "dst_amount_before":
            MULTISIG_DELEGATE_DST_AMOUNT_BEFORE,
        "supply_after": final_model["supply"],
        "src_amount_after": final_model["src_amount"],
        "dst_amount_after": final_model["dst_amount"],
        "src_closed": final["src"] == (0, None),
        "src_lamports_before_close": rents["src"],
        "rent_destination_lamports_before": 0,
        "rent_destination_lamports_after":
            final["rent_destination"][0],
        "rent_destination_lamports_delta":
            final["rent_destination"][0],
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "multisig_bytes_match":
            final["multisig"][1]
            == multisig_bytes(MULTISIG_M, members),
        "mint_bytes_match":
            final["mint"][1]
            == modeled_state(final_model)["mint"],
        "src_bytes_match":
            final["src"][1]
            == modeled_state(final_model)["src"],
        "dst_bytes_match":
            final["dst"][1] == modeled_state(final_model)["dst"],
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "mint_decoded": behavior.decode_mint(final["mint"][1])
                        if final["mint"][1] else None,
        "src_decoded": behavior.decode_account(final["src"][1])
                       if final["src"][1] else None,
        "dst_decoded": behavior.decode_account(final["dst"][1])
                       if final["dst"][1] else None,
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["expect_ok"])
        and all(not r["unchanged"] for r in rows
                if r["expect_ok"])
        and leg["multisig_bytes_match"]
        and leg["mint_bytes_match"]
        and leg["src_bytes_match"]
        and leg["dst_bytes_match"]
        and leg["src_closed"]
        and leg["rent_destination_lamports_delta"]
            == leg["src_lamports_before_close"])
    return leg


# --- multisig-owner approve/revoke leg ---------------------------
# The mirror of the delegate/close leg above: there the
# multisig was the delegate over a holder-owned source and
# the holder approved and revoked it. Here the multisig is
# the source account's owner and a single key is the
# delegate, so Approve and Revoke themselves are the
# threshold-checked instructions: one member, a member plus
# a nonmember, and one member listed twice are refused on
# each, two distinct members succeed. Between them the
# delegate spends alone under the approved amount, a second
# Approve by two members replaces (does not add to) the
# remaining delegated amount, and after Revoke the delegate
# cannot move funds until two members approve it again;
# spending that full re-approved amount clears the delegate
# with no Revoke. The multisig then transfers the remainder
# as owner. Refusals leave the multisig, mint, source, and
# destination bytes and lamports unchanged; the exact
# modeled bytes and lamports are compared after every case.
MULTISIG_OWNER_DELEGATE_SRC_AMOUNT = 1_000_000
MULTISIG_OWNER_DELEGATE_DST_AMOUNT_BEFORE = 7
MULTISIG_OWNER_DELEGATE_APPROVED_AMOUNT = 400_000
MULTISIG_OWNER_DELEGATE_REFUSAL_AMOUNT = 111_111
MULTISIG_OWNER_DELEGATE_FIRST_AMOUNT = 123_457
MULTISIG_OWNER_DELEGATE_OVERWRITE_AMOUNT = 200_000
MULTISIG_OWNER_DELEGATE_REAPPROVED_AMOUNT = 150_001


def multisig_owner_delegate_cases(
        addresses,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. The multisig is already
    initialized 2-of-3 and owns the source (funded); the
    destination is holder-owned with a pre-existing
    balance; no delegate is set. Model is the exact
    state after the case: source and destination
    amounts, whether the single-key delegate is set,
    the remaining delegated amount, and the stale
    delegate slot bytes after the delegate is cleared
    (the pinned SPL Token bytes leave the cleared
    delegate pubkey in the slot, Token-2022 zeroes it,
    as in the behavior model). Each refusal differs
    from a succeeding instruction in one respect --
    signer set, repetition, delegated cap, or revoked
    delegate -- so the refusal is attributable to that
    one difference."""
    members = [addresses[role] for role in
               ("member_a", "member_b", "member_c")]
    a, b, c = members
    multisig = addresses["multisig"]
    mint, src, dst = (addresses["mint"], addresses["src"],
                      addresses["dst"])
    mallory = addresses["mallory"]
    delegate = addresses["delegate"]
    supply = (MULTISIG_OWNER_DELEGATE_SRC_AMOUNT
              + MULTISIG_OWNER_DELEGATE_DST_AMOUNT_BEFORE)
    stale = ("delegate"
             if token_program_id
             == behavior.TOKEN_PROGRAM_ID else None)
    before = {"supply": supply,
              "src_amount":
                  MULTISIG_OWNER_DELEGATE_SRC_AMOUNT,
              "dst_amount":
                  MULTISIG_OWNER_DELEGATE_DST_AMOUNT_BEFORE,
              "delegate": None, "delegated_amount": 0,
              "delegate_stale": None}
    approved = {
        **before, "delegate": "delegate",
        "delegated_amount":
            MULTISIG_OWNER_DELEGATE_APPROVED_AMOUNT}
    after_first = {
        **approved,
        "src_amount": (MULTISIG_OWNER_DELEGATE_SRC_AMOUNT
                       - MULTISIG_OWNER_DELEGATE_FIRST_AMOUNT),
        "dst_amount": (
            MULTISIG_OWNER_DELEGATE_DST_AMOUNT_BEFORE
            + MULTISIG_OWNER_DELEGATE_FIRST_AMOUNT),
        "delegated_amount": (
            MULTISIG_OWNER_DELEGATE_APPROVED_AMOUNT
            - MULTISIG_OWNER_DELEGATE_FIRST_AMOUNT)}
    overwritten = {
        **after_first,
        "delegated_amount":
            MULTISIG_OWNER_DELEGATE_OVERWRITE_AMOUNT}
    revoked = {**overwritten, "delegate": None,
               "delegated_amount": 0, "delegate_stale": stale}
    reapproved = {
        **revoked, "delegate": "delegate",
        "delegated_amount":
            MULTISIG_OWNER_DELEGATE_REAPPROVED_AMOUNT,
        "delegate_stale": None}
    full_spend = {
        **reapproved,
        "src_amount": (reapproved["src_amount"]
                       - MULTISIG_OWNER_DELEGATE_REAPPROVED_AMOUNT),
        "dst_amount": (reapproved["dst_amount"]
                       + MULTISIG_OWNER_DELEGATE_REAPPROVED_AMOUNT),
        "delegate": None, "delegated_amount": 0,
        "delegate_stale": stale}
    drained = {**full_spend, "src_amount": 0,
               "dst_amount": supply}

    def approve(signer_accounts, amount):
        return multisig_approve_instruction(
            src, delegate, multisig, amount,
            token_program_id, signer_accounts,
            owner_signer=False)

    def revoke(signer_accounts):
        return multisig_revoke_instruction(
            src, multisig, token_program_id,
            signer_accounts, owner_signer=False)

    def delegate_transfer(amount):
        return multisig_transfer_instruction(
            src, mint, dst, delegate, [(delegate, True)],
            amount, token_program_id)

    def owner_transfer(signer_accounts, amount):
        return multisig_transfer_instruction(
            src, mint, dst, multisig, signer_accounts,
            amount, token_program_id)

    refusal = MULTISIG_OWNER_DELEGATE_REFUSAL_AMOUNT
    return [
        ("approve-one-member",
         approve([(a, True)],
                 MULTISIG_OWNER_DELEGATE_APPROVED_AMOUNT),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), before),
        ("approve-member-and-nonmember",
         approve([(a, True), (mallory, True)],
                 MULTISIG_OWNER_DELEGATE_APPROVED_AMOUNT),
         False, "a nonmember signature does not count "
                "toward the threshold",
         ("member_a", "mallory"), before),
        ("approve-duplicate-member",
         approve([(a, True), (a, True)],
                 MULTISIG_OWNER_DELEGATE_APPROVED_AMOUNT),
         False, "one member listed twice is still one "
                "distinct member",
         ("member_a",), before),
        ("approve-two-members",
         approve([(a, True), (b, True)],
                 MULTISIG_OWNER_DELEGATE_APPROVED_AMOUNT),
         True, None, ("member_a", "member_b"), approved),
        ("delegate-transfer-over-delegated-amount",
         delegate_transfer(
             MULTISIG_OWNER_DELEGATE_APPROVED_AMOUNT + 1),
         False, "amount exceeds the delegated amount, "
                "though the balance covers it",
         ("delegate",), approved),
        ("delegate-transfer",
         delegate_transfer(
             MULTISIG_OWNER_DELEGATE_FIRST_AMOUNT),
         True, None, ("delegate",), after_first),
        ("approve-overwrite-two-members",
         approve([(b, True), (c, True)],
                 MULTISIG_OWNER_DELEGATE_OVERWRITE_AMOUNT),
         True, None, ("member_b", "member_c"), overwritten),
        ("delegate-transfer-over-overwritten-amount",
         delegate_transfer(
             MULTISIG_OWNER_DELEGATE_OVERWRITE_AMOUNT + 1),
         False, "the second Approve replaced the "
                "remaining delegated amount; it did not "
                "add to it",
         ("delegate",), overwritten),
        ("revoke-one-member",
         revoke([(a, True)]),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), overwritten),
        ("revoke-member-and-nonmember",
         revoke([(a, True), (mallory, True)]),
         False, "a nonmember signature does not count "
                "toward the threshold",
         ("member_a", "mallory"), overwritten),
        ("revoke-duplicate-member",
         revoke([(b, True), (b, True)]),
         False, "one member listed twice is still one "
                "distinct member",
         ("member_b",), overwritten),
        ("revoke-two-members",
         revoke([(b, True), (c, True)]),
         True, None, ("member_b", "member_c"), revoked),
        ("delegate-transfer-after-revoke",
         delegate_transfer(refusal),
         False, "the delegate was revoked by the "
                "multisig owner",
         ("delegate",), revoked),
        ("approve-again-two-members",
         approve([(a, True), (c, True)],
                 MULTISIG_OWNER_DELEGATE_REAPPROVED_AMOUNT),
         True, None, ("member_a", "member_c"), reapproved),
        ("delegate-transfer-full-delegated-amount",
         delegate_transfer(
             MULTISIG_OWNER_DELEGATE_REAPPROVED_AMOUNT),
         True, None, ("delegate",), full_spend),
        ("owner-transfer-one-member",
         owner_transfer([(a, True)], refusal),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), full_spend),
        ("owner-transfer-two-members",
         owner_transfer([(a, True), (b, True)],
                        full_spend["src_amount"]),
         True, None, ("member_a", "member_b"), drained),
    ]


def _multisig_owner_delegate_leg(
        url, payer,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """2-of-3 multisig as account owner approving and
    revoking a single-key delegate on the validator.

    Setup creates a 355-byte multisig account, an
    extension-free mint (the validator payer is mint
    authority, no freeze authority), a source token
    account owned by the multisig, and a destination
    owned by a separate holder, funded with distinct
    modeled balances. The
    multisig_owner_delegate_cases sequence then runs
    as signed transactions with the validator payer
    as fee payer only; bytes and lamports of the
    multisig, mint, source, and destination are read
    back after every case and compared to the exact
    modeled state, refusals included. Run for both
    pinned token programs; the plain (non-ATA) token
    accounts are 165 bytes under each, since the mint
    carries no extensions. ApproveChecked, Burn by
    the delegate, approving a different delegate over
    a set one, and a multisig delegate (the previous
    leg) are not exercised here."""
    token_key = chain.b58decode(token_program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    suffix = "-2022" if is_2022 else ""

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-owner-delegate{suffix}-{name}"
            .encode()).digest())

    member_kps = {role: throwaway(role) for role in
                  ("member_a", "member_b", "member_c")}
    mallory = throwaway("mallory")
    holder = throwaway("holder")
    delegate = throwaway("delegate")
    account_kps = {
        role: throwaway(role)
        for role in ("multisig", "mint", "src", "dst")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"multisig": MULTISIG_LEN,
              "mint": behavior.MINT_LEN,
              "src": behavior.ACCOUNT_LEN,
              "dst": behavior.ACCOUNT_LEN}
    rents = {}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        rents[role] = rent
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, spaces[role])
            + token_key)])
    multisig = account_kps["multisig"].pubkey
    mint = account_kps["mint"].pubkey
    src = account_kps["src"].pubkey
    dst = account_kps["dst"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    send_step("initialize-multisig", [payer], [
        initialize_multisig_instruction(
            multisig, members, MULTISIG_M,
            token_program_id)])
    send_step("initialize-mint", [payer], [(
        token_key, [(mint, False, True)],
        bytes([20, behavior.DECIMALS]) + payer.pubkey
        + b"\x00")])
    for step, account, owner in (
            ("initialize-src", src, multisig),
            ("initialize-dst", dst, holder.pubkey)):
        send_step(step, [payer], [(
            token_key,
            [(account, False, True), (mint, False, False)],
            bytes([18]) + owner)])
    for step, dest, amount in (
            ("mint-src-amount", src,
             MULTISIG_OWNER_DELEGATE_SRC_AMOUNT),
            ("mint-dst-amount", dst,
             MULTISIG_OWNER_DELEGATE_DST_AMOUNT_BEFORE)):
        send_step(step, [payer], [(
            token_key,
            [(mint, False, True), (dest, False, True),
             (payer.pubkey, True, False)],
            bytes([7]) + struct.pack("<Q", amount))])

    def modeled_state(model):
        return {
            "multisig": multisig_bytes(MULTISIG_M, members),
            "mint": behavior.encode_mint({
                "initialized": True,
                "decimals": behavior.DECIMALS,
                "supply": model["supply"],
                "mint_authority": payer.pubkey,
                "freeze_authority": None}),
            "src": behavior.encode_account({
                "initialized": True, "mint": mint,
                "owner": multisig,
                "amount": model["src_amount"],
                "delegate": delegate.pubkey
                    if model["delegate"] else None,
                "delegate_stale": delegate.pubkey
                    if model["delegate_stale"] else None,
                "state": 1, "is_native": None,
                "delegated_amount":
                    model["delegated_amount"],
                "close_authority": None}),
            "dst": behavior.encode_account({
                "initialized": True, "mint": mint,
                "owner": holder.pubkey,
                "amount": model["dst_amount"],
                "delegate": None, "state": 1,
                "is_native": None, "delegated_amount": 0,
                "close_authority": None}),
        }

    def modeled_lamports(model):
        return dict(rents)

    watched = {"multisig": multisig, "mint": mint,
               "src": src, "dst": dst}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    addresses = {
        "multisig": multisig, "mint": mint, "src": src,
        "dst": dst, "mallory": mallory.pubkey,
        "delegate": delegate.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    signer_kps = {**member_kps, "mallory": mallory,
                  "delegate": delegate}
    previous = snapshot()
    supply = (MULTISIG_OWNER_DELEGATE_SRC_AMOUNT
              + MULTISIG_OWNER_DELEGATE_DST_AMOUNT_BEFORE)
    pre_model = {"supply": supply,
                 "src_amount":
                     MULTISIG_OWNER_DELEGATE_SRC_AMOUNT,
                 "dst_amount":
                     MULTISIG_OWNER_DELEGATE_DST_AMOUNT_BEFORE,
                 "delegate": None, "delegated_amount": 0,
                 "delegate_stale": None}
    pre_state_match = all(
        previous[role]
        == (modeled_lamports(pre_model)[role],
            modeled_state(pre_model)[role])
        for role in watched)
    rows = []
    for label, instruction, expect_ok, reason, signers, \
            model in multisig_owner_delegate_cases(
                addresses, token_program_id):
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        expected_lamports = modeled_lamports(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == expected_lamports[role]
                for role in watched),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
    final = previous
    final_model = rows[-1]["model"]
    leg = {
        "note": "pinned "
                + ("Token-2022" if is_2022 else "SPL Token")
                + " bytes preloaded at its canonical id, "
                "as in the token legs; one 2-of-3 "
                "multisig account owns the source, so "
                "Approve and Revoke of a single-key "
                "delegate each need two distinct member "
                "signatures. The delegate then spends "
                "alone within the approved amount and "
                "cannot exceed it; a second Approve "
                "replaces the remaining delegated "
                "amount rather than adding to it; after "
                "Revoke the delegate cannot move funds "
                "until two members approve it again, and "
                "spending that full amount clears the "
                "delegate with no Revoke. Two members "
                "then transfer the remainder as owner. "
                "The fee payer is a separate key and "
                "signs no case as a member. "
                "ApproveChecked, Burn by the delegate, "
                "approving a different delegate over a "
                "set one, and mints carrying extensions "
                "are not exercised; not an audit",
        "token_program_id": token_program_id,
        "multisig_len": MULTISIG_LEN,
        "multisig_m": MULTISIG_M,
        "multisig_n": len(members),
        "members": [chain.b58encode(m) for m in members],
        "multisig_account": chain.b58encode(multisig),
        "mint": chain.b58encode(mint),
        "src": chain.b58encode(src),
        "dst": chain.b58encode(dst),
        "src_owner": chain.b58encode(multisig),
        "dst_owner": chain.b58encode(holder.pubkey),
        "delegate_account": chain.b58encode(delegate.pubkey),
        "approved_amount":
            MULTISIG_OWNER_DELEGATE_APPROVED_AMOUNT,
        "first_amount":
            MULTISIG_OWNER_DELEGATE_FIRST_AMOUNT,
        "overwrite_amount":
            MULTISIG_OWNER_DELEGATE_OVERWRITE_AMOUNT,
        "reapproved_amount":
            MULTISIG_OWNER_DELEGATE_REAPPROVED_AMOUNT,
        "src_amount_before":
            MULTISIG_OWNER_DELEGATE_SRC_AMOUNT,
        "dst_amount_before":
            MULTISIG_OWNER_DELEGATE_DST_AMOUNT_BEFORE,
        "supply_after": final_model["supply"],
        "src_amount_after": final_model["src_amount"],
        "dst_amount_after": final_model["dst_amount"],
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "multisig_bytes_match":
            final["multisig"][1]
            == multisig_bytes(MULTISIG_M, members),
        "mint_bytes_match":
            final["mint"][1]
            == modeled_state(final_model)["mint"],
        "src_bytes_match":
            final["src"][1]
            == modeled_state(final_model)["src"],
        "dst_bytes_match":
            final["dst"][1] == modeled_state(final_model)["dst"],
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "mint_decoded": behavior.decode_mint(final["mint"][1])
                        if final["mint"][1] else None,
        "src_decoded": behavior.decode_account(final["src"][1])
                       if final["src"][1] else None,
        "dst_decoded": behavior.decode_account(final["dst"][1])
                       if final["dst"][1] else None,
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["expect_ok"])
        and all(not r["unchanged"] for r in rows
                if r["expect_ok"])
        and leg["multisig_bytes_match"]
        and leg["mint_bytes_match"]
        and leg["src_bytes_match"]
        and leg["dst_bytes_match"]
        and final_model["src_amount"] == 0
        and final_model["dst_amount"] == supply
        and final_model["delegate"] is None
        and final_model["delegated_amount"] == 0)
    return leg


# --- multisig set-authority variants leg -------------------------
# The SetAuthority variants the earlier multisig legs
# did not sample, against each pinned token program in
# turn: one 2-of-3 multisig starts as mint authority,
# freeze authority, and source account owner. Two
# distinct members rotate the freeze authority (type
# 1) to a single key -- one member, a member plus a
# nonmember, and one member listed twice are refused
# first -- after which the former multisig cannot
# freeze and the new key freezes and thaws. Rotating
# the account owner (type 2) is refused while the
# source is frozen, even with two members. The
# multisig then sets a close authority (type 3);
# once set, the owner multisig cannot clear it even
# with two members, only the close authority itself
# clears it. Two members rotate the account owner to
# a single key, after which the former multisig
# cannot transfer and the new owner can. Two members
# clear the mint authority (type 0 to none); the
# former multisig can then neither mint nor set a
# new mint authority, so the supply is fixed. The
# freeze authority rotates back to the multisig by
# the single key and two members clear it too;
# afterwards the multisig can neither freeze nor set
# a new freeze authority. Refusals leave the
# multisig, mint, source, and destination bytes and
# lamports unchanged; the exact modeled bytes and
# lamports are compared after every case, including
# the stale pubkey bytes a cleared COption slot
# leaves behind (the pinned SPL Token bytes leave
# them, Token-2022 zeroes them, as with the cleared
# delegate slot in the earlier legs). Clearing the
# account owner (no none form is sampled),
# Token-2022 extension authorities (types 4 and
# up), and mints carrying extensions are not
# exercised.
MULTISIG_SET_AUTHORITY_SRC_AMOUNT = 1_000_000
MULTISIG_SET_AUTHORITY_DST_AMOUNT_BEFORE = 7
MULTISIG_SET_AUTHORITY_REFUSAL_AMOUNT = 111_111
MULTISIG_SET_AUTHORITY_TRANSFER_AMOUNT = 123_457


def multisig_set_authority_instruction(
        account, authority, signer_accounts,
        authority_type, new_authority,
        token_program_id=behavior.TOKEN_PROGRAM_ID,
        authority_signer=False):
    """SetAuthority instruction tuple. Pure.
    authority_type is 0 (mint tokens), 1 (freeze
    account), 2 (account owner), or 3 (close
    account); new_authority is a pubkey or None to
    clear the authority. The new authority is a
    one-byte COption tag plus the pubkey when
    present in the instruction data. signer_accounts
    is [(pubkey, signer)] listed after the
    authority; authority_signer flags the authority
    account itself as a signer, the single-key
    form."""
    return (chain.b58decode(token_program_id),
            [(account, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([6, authority_type])
            + (b"\x00" if new_authority is None
               else b"\x01" + new_authority))


def multisig_set_authority_cases(
        addresses,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. The multisig is already
    initialized 2-of-3 and starts as the mint's mint
    and freeze authority and the funded source's
    owner; the destination is holder-owned with a
    pre-existing balance. Model is the exact state
    after the case: supply, source and destination
    amounts, source state (1 initialized, 2 frozen),
    which role holds each authority field, and the
    stale pubkey slot bytes after an authority is
    cleared (the pinned SPL Token bytes leave the
    cleared pubkey in the slot, Token-2022 zeroes
    it, as in the behavior model). Each refusal
    differs from a succeeding instruction in one
    respect -- signer set, repetition, frozen state,
    a rotated authority, or a cleared authority --
    so the refusal is attributable to that one
    difference."""
    members = [addresses[role] for role in
               ("member_a", "member_b", "member_c")]
    a, b, c = members
    multisig = addresses["multisig"]
    mint, src, dst = (addresses["mint"], addresses["src"],
                      addresses["dst"])
    mallory = addresses["mallory"]
    holder = addresses["holder"]
    freeze_key = addresses["freeze_key"]
    close_key = addresses["close_key"]
    supply = (MULTISIG_SET_AUTHORITY_SRC_AMOUNT
              + MULTISIG_SET_AUTHORITY_DST_AMOUNT_BEFORE)
    def stale(role):
        return (role
                if token_program_id
                == behavior.TOKEN_PROGRAM_ID else None)
    before = {"supply": supply,
              "src_amount":
                  MULTISIG_SET_AUTHORITY_SRC_AMOUNT,
              "dst_amount":
                  MULTISIG_SET_AUTHORITY_DST_AMOUNT_BEFORE,
              "src_state": 1,
              "mint_authority": "multisig",
              "mint_authority_stale": None,
              "freeze_authority": "multisig",
              "freeze_authority_stale": None,
              "src_owner": "multisig",
              "close_authority": None,
              "close_authority_stale": None}
    freeze_rotated = {**before,
                      "freeze_authority": "freeze_key"}
    frozen = {**freeze_rotated, "src_state": 2}
    close_set = {**freeze_rotated,
                 "close_authority": "close_key"}
    close_cleared = {
        **close_set, "close_authority": None,
        "close_authority_stale": stale("close_key")}
    owner_rotated = {**close_cleared,
                     "src_owner": "holder"}
    after_transfer = {
        **owner_rotated,
        "src_amount": (
            MULTISIG_SET_AUTHORITY_SRC_AMOUNT
            - MULTISIG_SET_AUTHORITY_TRANSFER_AMOUNT),
        "dst_amount": (
            MULTISIG_SET_AUTHORITY_DST_AMOUNT_BEFORE
            + MULTISIG_SET_AUTHORITY_TRANSFER_AMOUNT)}
    mint_cleared = {
        **after_transfer, "mint_authority": None,
        "mint_authority_stale": stale("multisig")}
    freeze_back = {**mint_cleared,
                   "freeze_authority": "multisig"}
    freeze_cleared = {
        **freeze_back, "freeze_authority": None,
        "freeze_authority_stale": stale("multisig")}

    def set_authority(account, authority, signer_accounts,
                      authority_type, new_authority,
                      authority_signer=False):
        return multisig_set_authority_instruction(
            account, authority, signer_accounts,
            authority_type, new_authority,
            token_program_id,
            authority_signer=authority_signer)

    def freeze(authority, signer_accounts, thaw=False):
        return multisig_freeze_instruction(
            src, mint, authority, signer_accounts,
            token_program_id, thaw=thaw)

    refusal = MULTISIG_SET_AUTHORITY_REFUSAL_AMOUNT
    return [
        ("set-freeze-authority-one-member",
         set_authority(mint, multisig, [(a, True)], 1,
                       freeze_key),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), before),
        ("set-freeze-authority-member-and-nonmember",
         set_authority(mint, multisig,
                       [(a, True), (mallory, True)], 1,
                       freeze_key),
         False, "a nonmember signature does not count "
                "toward the threshold",
         ("member_a", "mallory"), before),
        ("set-freeze-authority-duplicate-member",
         set_authority(mint, multisig,
                       [(a, True), (a, True)], 1,
                       freeze_key),
         False, "one member listed twice is still one "
                "distinct member",
         ("member_a",), before),
        ("set-freeze-authority-two-members",
         set_authority(mint, multisig,
                       [(a, True), (b, True)], 1,
                       freeze_key),
         True, None, ("member_a", "member_b"),
         freeze_rotated),
        ("freeze-by-former-multisig",
         freeze(multisig, [(a, True), (b, True)]),
         False, "the multisig is no longer the freeze "
                "authority",
         ("member_a", "member_b"), freeze_rotated),
        ("freeze-by-new-authority",
         freeze(freeze_key, [(freeze_key, True)]),
         True, None, ("freeze_key",), frozen),
        ("set-account-owner-while-frozen",
         set_authority(src, multisig,
                       [(a, True), (b, True)], 2, holder),
         False, "the source account is frozen, so its "
                "owner cannot rotate",
         ("member_a", "member_b"), frozen),
        ("thaw-by-new-authority",
         freeze(freeze_key, [(freeze_key, True)],
                thaw=True),
         True, None, ("freeze_key",), freeze_rotated),
        ("set-close-authority-one-member",
         set_authority(src, multisig, [(c, True)], 3,
                       close_key),
         False, "one member is below the 2-of-3 threshold",
         ("member_c",), freeze_rotated),
        ("set-close-authority-two-members",
         set_authority(src, multisig,
                       [(a, True), (c, True)], 3,
                       close_key),
         True, None, ("member_a", "member_c"), close_set),
        ("clear-close-authority-by-owner",
         set_authority(src, multisig,
                       [(a, True), (b, True)], 3, None),
         False, "once a close authority is set, the "
                "owner multisig cannot clear it",
         ("member_a", "member_b"), close_set),
        ("clear-close-authority-by-close-authority",
         set_authority(src, close_key, [], 3, None,
                       authority_signer=True),
         True, None, ("close_key",), close_cleared),
        ("set-account-owner-one-member",
         set_authority(src, multisig, [(a, True)], 2,
                       holder),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), close_cleared),
        ("set-account-owner-duplicate-member",
         set_authority(src, multisig,
                       [(b, True), (b, True)], 2, holder),
         False, "one member listed twice is still one "
                "distinct member",
         ("member_b",), close_cleared),
        ("set-account-owner-two-members",
         set_authority(src, multisig,
                       [(b, True), (c, True)], 2, holder),
         True, None, ("member_b", "member_c"),
         owner_rotated),
        ("transfer-by-former-multisig-owner",
         multisig_transfer_instruction(
             src, mint, dst, multisig,
             [(a, True), (b, True)], refusal,
             token_program_id),
         False, "the multisig is no longer the account "
                "owner",
         ("member_a", "member_b"), owner_rotated),
        ("transfer-by-new-owner",
         multisig_transfer_instruction(
             src, mint, dst, holder, [(holder, True)],
             MULTISIG_SET_AUTHORITY_TRANSFER_AMOUNT,
             token_program_id),
         True, None, ("holder",), after_transfer),
        ("clear-mint-authority-one-member",
         set_authority(mint, multisig, [(a, True)], 0,
                       None),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), after_transfer),
        ("clear-mint-authority-duplicate-member",
         set_authority(mint, multisig,
                       [(c, True), (c, True)], 0, None),
         False, "one member listed twice is still one "
                "distinct member",
         ("member_c",), after_transfer),
        ("clear-mint-authority-two-members",
         set_authority(mint, multisig,
                       [(a, True), (c, True)], 0, None),
         True, None, ("member_a", "member_c"),
         mint_cleared),
        ("mint-by-former-multisig",
         multisig_mint_instruction(
             mint, src, multisig, [(a, True), (b, True)],
             refusal, token_program_id),
         False, "the mint authority was cleared; the "
                "supply is fixed",
         ("member_a", "member_b"), mint_cleared),
        ("set-mint-authority-after-clear",
         set_authority(mint, multisig,
                       [(a, True), (b, True)], 0, holder),
         False, "a cleared mint authority cannot be "
                "set again",
         ("member_a", "member_b"), mint_cleared),
        ("set-freeze-authority-back-by-single-key",
         set_authority(mint, freeze_key, [], 1, multisig,
                       authority_signer=True),
         True, None, ("freeze_key",), freeze_back),
        ("clear-freeze-authority-one-member",
         set_authority(mint, multisig, [(b, True)], 1,
                       None),
         False, "one member is below the 2-of-3 threshold",
         ("member_b",), freeze_back),
        ("clear-freeze-authority-two-members",
         set_authority(mint, multisig,
                       [(b, True), (c, True)], 1, None),
         True, None, ("member_b", "member_c"),
         freeze_cleared),
        ("freeze-after-clear",
         freeze(multisig, [(a, True), (b, True)]),
         False, "the freeze authority was cleared; the "
                "account cannot be frozen",
         ("member_a", "member_b"), freeze_cleared),
        ("set-freeze-authority-after-clear",
         set_authority(mint, multisig,
                       [(a, True), (b, True)], 1,
                       freeze_key),
         False, "a cleared freeze authority cannot be "
                "set again",
         ("member_a", "member_b"), freeze_cleared),
    ]


def _multisig_set_authority_leg(
        url, payer,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """SetAuthority variants under a 2-of-3 multisig
    on the validator.

    Setup creates a 355-byte multisig account, an
    extension-free mint naming the multisig as both
    mint and freeze authority, a source token
    account owned by the multisig, and a destination
    owned by a separate holder; two members mint the
    modeled balances in setup. The
    multisig_set_authority_cases sequence then runs
    as signed transactions with the validator payer
    as fee payer only; bytes and lamports of the
    multisig, mint, source, and destination are read
    back after every case and compared to the exact
    modeled state, refusals included. Run for both
    pinned token programs; the plain (non-ATA) token
    accounts are 165 bytes under each, since the mint
    carries no extensions. Clearing the account
    owner, Token-2022 extension authorities (types
    4 and up), and mints carrying extensions are not
    exercised here."""
    token_key = chain.b58decode(token_program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    suffix = "-2022" if is_2022 else ""

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-set-authority{suffix}-{name}"
            .encode()).digest())

    member_kps = {role: throwaway(role) for role in
                  ("member_a", "member_b", "member_c")}
    mallory = throwaway("mallory")
    holder = throwaway("holder")
    freeze_key = throwaway("freeze-key")
    close_key = throwaway("close-key")
    account_kps = {
        role: throwaway(role)
        for role in ("multisig", "mint", "src", "dst")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"multisig": MULTISIG_LEN,
              "mint": behavior.MINT_LEN,
              "src": behavior.ACCOUNT_LEN,
              "dst": behavior.ACCOUNT_LEN}
    rents = {}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        rents[role] = rent
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, spaces[role])
            + token_key)])
    multisig = account_kps["multisig"].pubkey
    mint = account_kps["mint"].pubkey
    src = account_kps["src"].pubkey
    dst = account_kps["dst"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    role_pubkeys = {
        "multisig": multisig, "holder": holder.pubkey,
        "freeze_key": freeze_key.pubkey,
        "close_key": close_key.pubkey}
    send_step("initialize-multisig", [payer], [
        initialize_multisig_instruction(
            multisig, members, MULTISIG_M,
            token_program_id)])
    send_step("initialize-mint", [payer], [(
        token_key, [(mint, False, True)],
        bytes([20, behavior.DECIMALS]) + multisig
        + b"\x01" + multisig)])
    for step, account, owner in (
            ("initialize-src", src, multisig),
            ("initialize-dst", dst, holder.pubkey)):
        send_step(step, [payer], [(
            token_key,
            [(account, False, True), (mint, False, False)],
            bytes([18]) + owner)])
    for step, dest, amount in (
            ("mint-src-amount", src,
             MULTISIG_SET_AUTHORITY_SRC_AMOUNT),
            ("mint-dst-amount", dst,
             MULTISIG_SET_AUTHORITY_DST_AMOUNT_BEFORE)):
        send_step(step, [payer, member_kps["member_a"],
                         member_kps["member_b"]], [
            multisig_mint_instruction(
                mint, dest, multisig,
                [(members[0], True), (members[1], True)],
                amount, token_program_id)])

    def with_stale(data, slot_offset, stale_role):
        # A cleared COption keeps a zero tag; the
        # pinned SPL Token bytes leave the cleared
        # pubkey in the slot, Token-2022 zeroes it.
        # The model carries the stale role so the byte
        # comparison stays exact.
        if stale_role is None:
            return data
        return (data[:slot_offset]
                + role_pubkeys[stale_role]
                + data[slot_offset + 32:])

    def modeled_state(model):
        mint_bytes = behavior.encode_mint({
            "initialized": True,
            "decimals": behavior.DECIMALS,
            "supply": model["supply"],
            "mint_authority": role_pubkeys[
                model["mint_authority"]]
                if model["mint_authority"] else None,
            "freeze_authority": role_pubkeys[
                model["freeze_authority"]]
                if model["freeze_authority"] else None})
        mint_bytes = with_stale(
            mint_bytes, 4, model["mint_authority_stale"])
        mint_bytes = with_stale(
            mint_bytes, 50, model["freeze_authority_stale"])
        src_bytes = behavior.encode_account({
            "initialized": True, "mint": mint,
            "owner": role_pubkeys[model["src_owner"]],
            "amount": model["src_amount"],
            "delegate": None, "state": model["src_state"],
            "is_native": None, "delegated_amount": 0,
            "close_authority": role_pubkeys[
                model["close_authority"]]
                if model["close_authority"] else None})
        src_bytes = with_stale(
            src_bytes, 133, model["close_authority_stale"])
        return {
            "multisig": multisig_bytes(MULTISIG_M, members),
            "mint": mint_bytes,
            "src": src_bytes,
            "dst": behavior.encode_account({
                "initialized": True, "mint": mint,
                "owner": holder.pubkey,
                "amount": model["dst_amount"],
                "delegate": None, "state": 1,
                "is_native": None, "delegated_amount": 0,
                "close_authority": None}),
        }

    def modeled_lamports(model):
        return dict(rents)

    watched = {"multisig": multisig, "mint": mint,
               "src": src, "dst": dst}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    addresses = {
        "multisig": multisig, "mint": mint, "src": src,
        "dst": dst, "mallory": mallory.pubkey,
        "holder": holder.pubkey,
        "freeze_key": freeze_key.pubkey,
        "close_key": close_key.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    signer_kps = {**member_kps, "mallory": mallory,
                  "holder": holder, "freeze_key": freeze_key,
                  "close_key": close_key}
    previous = snapshot()
    supply = (MULTISIG_SET_AUTHORITY_SRC_AMOUNT
              + MULTISIG_SET_AUTHORITY_DST_AMOUNT_BEFORE)
    pre_model = {"supply": supply,
                 "src_amount":
                     MULTISIG_SET_AUTHORITY_SRC_AMOUNT,
                 "dst_amount":
                     MULTISIG_SET_AUTHORITY_DST_AMOUNT_BEFORE,
                 "src_state": 1,
                 "mint_authority": "multisig",
                 "mint_authority_stale": None,
                 "freeze_authority": "multisig",
                 "freeze_authority_stale": None,
                 "src_owner": "multisig",
                 "close_authority": None,
                 "close_authority_stale": None}
    pre_state_match = all(
        previous[role]
        == (modeled_lamports(pre_model)[role],
            modeled_state(pre_model)[role])
        for role in watched)
    rows = []
    for label, instruction, expect_ok, reason, signers, \
            model in multisig_set_authority_cases(
                addresses, token_program_id):
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        expected_lamports = modeled_lamports(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == expected_lamports[role]
                for role in watched),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
    final = previous
    final_model = rows[-1]["model"]
    leg = {
        "note": "pinned "
                + ("Token-2022" if is_2022 else "SPL Token")
                + " bytes preloaded at its canonical id, "
                "as in the token legs; one 2-of-3 "
                "multisig account starts as mint "
                "authority, freeze authority, and "
                "source owner. Two distinct members "
                "rotate the freeze authority to a "
                "single key, set then cannot clear a "
                "close authority (only the close "
                "authority itself clears it), rotate "
                "the account owner to a single key "
                "(refused while frozen), and clear "
                "the mint and freeze authorities; a "
                "cleared authority can neither act "
                "nor be set again. The fee payer is a "
                "separate key and signs no case as a "
                "member. Clearing the account owner, "
                "Token-2022 extension authorities "
                "(types 4 and up), and mints carrying "
                "extensions are not exercised; not an "
                "audit",
        "token_program_id": token_program_id,
        "multisig_len": MULTISIG_LEN,
        "multisig_m": MULTISIG_M,
        "multisig_n": len(members),
        "members": [chain.b58encode(m) for m in members],
        "multisig_account": chain.b58encode(multisig),
        "mint": chain.b58encode(mint),
        "src": chain.b58encode(src),
        "dst": chain.b58encode(dst),
        "src_owner_before": chain.b58encode(multisig),
        "src_owner_after": chain.b58encode(holder.pubkey),
        "dst_owner": chain.b58encode(holder.pubkey),
        "holder_account": chain.b58encode(holder.pubkey),
        "freeze_authority_account":
            chain.b58encode(freeze_key.pubkey),
        "close_authority_account":
            chain.b58encode(close_key.pubkey),
        "transfer_amount":
            MULTISIG_SET_AUTHORITY_TRANSFER_AMOUNT,
        "src_amount_before":
            MULTISIG_SET_AUTHORITY_SRC_AMOUNT,
        "dst_amount_before":
            MULTISIG_SET_AUTHORITY_DST_AMOUNT_BEFORE,
        "supply_after": final_model["supply"],
        "src_amount_after": final_model["src_amount"],
        "dst_amount_after": final_model["dst_amount"],
        "mint_authority_after":
            final_model["mint_authority"],
        "freeze_authority_after":
            final_model["freeze_authority"],
        "close_authority_after":
            final_model["close_authority"],
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "multisig_bytes_match":
            final["multisig"][1]
            == multisig_bytes(MULTISIG_M, members),
        "mint_bytes_match":
            final["mint"][1]
            == modeled_state(final_model)["mint"],
        "src_bytes_match":
            final["src"][1]
            == modeled_state(final_model)["src"],
        "dst_bytes_match":
            final["dst"][1] == modeled_state(final_model)["dst"],
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "mint_decoded": behavior.decode_mint(final["mint"][1])
                        if final["mint"][1] else None,
        "src_decoded": behavior.decode_account(final["src"][1])
                       if final["src"][1] else None,
        "dst_decoded": behavior.decode_account(final["dst"][1])
                       if final["dst"][1] else None,
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["expect_ok"])
        and all(not r["unchanged"] for r in rows
                if r["expect_ok"])
        and leg["multisig_bytes_match"]
        and leg["mint_bytes_match"]
        and leg["src_bytes_match"]
        and leg["dst_bytes_match"]
        and final_model["mint_authority"] is None
        and final_model["freeze_authority"] is None
        and final_model["close_authority"] is None
        and final_model["src_owner"] == "holder"
        and final_model["src_state"] == 1
        and final_model["supply"] == supply
        and final_model["src_amount"]
            + final_model["dst_amount"] == supply)
    return leg


# --- multisig checked/burn leg -----------------------------------
# The checked variants and burns the earlier multisig
# legs did not sample, against each pinned token
# program in turn: one 2-of-3 multisig is mint
# authority, freeze authority, and source account
# owner. MintToChecked (data [14, amount, decimals])
# and ApproveChecked ([13, amount, decimals], mint
# account listed) need two distinct members and the
# mint's decimals byte; the delegate they approve
# burns unchecked (Burn, [8, amount]) within the
# delegated amount and burns the remainder checked
# (BurnChecked, [15, amount, decimals]), which
# clears the delegate. Burn and BurnChecked under
# the multisig owner need the threshold, and the
# checked form also the decimals byte and a balance
# covering the amount; supply falls with the source
# on every burn. Frozen, the source refuses both
# MintToChecked into it and BurnChecked out of it
# even under two members. Refusals leave the
# multisig, mint, source, and destination bytes and
# lamports unchanged; the exact modeled bytes and
# lamports are compared after every case, including
# the stale delegate slot bytes after the delegate
# clears (the pinned SPL Token bytes leave them,
# Token-2022 zeroes them, as in the earlier legs).
# Burn under a multisig delegate, approving a
# different delegate over a set one, and mints
# carrying extensions are not exercised.
MULTISIG_CHECKED_BURN_DST_AMOUNT_BEFORE = 7
MULTISIG_CHECKED_BURN_MINTED_AMOUNT = 1_000_000
MULTISIG_CHECKED_BURN_APPROVED_AMOUNT = 400_000
MULTISIG_CHECKED_BURN_DELEGATE_BURN_AMOUNT = 123_457
MULTISIG_CHECKED_BURN_DELEGATE_BURN_CHECKED_AMOUNT = (
    MULTISIG_CHECKED_BURN_APPROVED_AMOUNT
    - MULTISIG_CHECKED_BURN_DELEGATE_BURN_AMOUNT)
MULTISIG_CHECKED_BURN_OWNER_BURN_AMOUNT = 100_001
MULTISIG_CHECKED_BURN_OWNER_BURN_CHECKED_AMOUNT = 200_003
MULTISIG_CHECKED_BURN_REFUSAL_AMOUNT = 111_111


def multisig_mint_checked_instruction(
        mint, dst, authority, signer_accounts, amount,
        token_program_id=behavior.TOKEN_PROGRAM_ID,
        decimals=behavior.DECIMALS):
    """MintToChecked instruction tuple. Pure.
    signer_accounts is [(pubkey, signer)] listed
    after the authority, as in
    multisig_mint_instruction; the decimals byte
    must match the mint's."""
    return (chain.b58decode(token_program_id),
            [(mint, False, True), (dst, False, True),
             (authority, False, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([14]) + struct.pack("<Q", amount)
            + bytes([decimals]))


def multisig_approve_checked_instruction(
        src, mint, delegate, owner, signer_accounts,
        amount,
        token_program_id=behavior.TOKEN_PROGRAM_ID,
        decimals=behavior.DECIMALS):
    """ApproveChecked instruction tuple. Pure. The
    mint account is listed readonly between the
    source and the delegate; signer_accounts is
    [(pubkey, signer)] listed after the owner
    multisig account, unsigned itself."""
    return (chain.b58decode(token_program_id),
            [(src, False, True), (mint, False, False),
             (delegate, False, False),
             (owner, False, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([13]) + struct.pack("<Q", amount)
            + bytes([decimals]))


def multisig_burn_instruction(
        src, mint, authority, signer_accounts, amount,
        token_program_id=behavior.TOKEN_PROGRAM_ID,
        authority_signer=False, checked=False,
        decimals=behavior.DECIMALS):
    """Burn (checked=False) or BurnChecked
    instruction tuple. Pure. signer_accounts is
    [(pubkey, signer)] listed after the authority;
    authority_signer flags the authority account
    itself as a signer, the single-key delegate
    form. The checked form appends the decimals
    byte, which must match the mint's."""
    return (chain.b58decode(token_program_id),
            [(src, False, True), (mint, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([15 if checked else 8])
            + struct.pack("<Q", amount)
            + (bytes([decimals]) if checked else b""))


def multisig_checked_burn_cases(
        addresses,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. The multisig is already
    initialized 2-of-3 and starts as the mint's mint
    and freeze authority and the empty source's
    owner; the destination is holder-owned with a
    pre-existing balance. Model is the exact state
    after the case: supply, source and destination
    amounts, source state (1 initialized, 2 frozen),
    whether the single-key delegate is set, the
    remaining delegated amount, and the stale
    delegate slot bytes after the delegate clears
    (the pinned SPL Token bytes leave the cleared
    delegate pubkey in the slot, Token-2022 zeroes
    it, as in the behavior model). Each refusal
    differs from a succeeding instruction in one
    respect -- signer set, repetition, decimals
    byte, delegated cap, cleared delegate, balance,
    or frozen state -- so the refusal is
    attributable to that one difference."""
    members = [addresses[role] for role in
               ("member_a", "member_b", "member_c")]
    a, b, c = members
    multisig = addresses["multisig"]
    mint, src = addresses["mint"], addresses["src"]
    mallory = addresses["mallory"]
    delegate = addresses["delegate"]
    stale = ("delegate"
             if token_program_id
             == behavior.TOKEN_PROGRAM_ID else None)
    before = {"supply":
                  MULTISIG_CHECKED_BURN_DST_AMOUNT_BEFORE,
              "src_amount": 0,
              "dst_amount":
                  MULTISIG_CHECKED_BURN_DST_AMOUNT_BEFORE,
              "src_state": 1,
              "delegate": None, "delegated_amount": 0,
              "delegate_stale": None}
    minted = {
        **before,
        "supply": (before["supply"]
                   + MULTISIG_CHECKED_BURN_MINTED_AMOUNT),
        "src_amount": MULTISIG_CHECKED_BURN_MINTED_AMOUNT}
    approved = {
        **minted, "delegate": "delegate",
        "delegated_amount":
            MULTISIG_CHECKED_BURN_APPROVED_AMOUNT}
    after_delegate_burn = {
        **approved,
        "supply": (approved["supply"]
                   - MULTISIG_CHECKED_BURN_DELEGATE_BURN_AMOUNT),
        "src_amount": (
            approved["src_amount"]
            - MULTISIG_CHECKED_BURN_DELEGATE_BURN_AMOUNT),
        "delegated_amount": (
            MULTISIG_CHECKED_BURN_APPROVED_AMOUNT
            - MULTISIG_CHECKED_BURN_DELEGATE_BURN_AMOUNT)}
    delegate_cleared = {
        **after_delegate_burn,
        "supply": (
            after_delegate_burn["supply"]
            - MULTISIG_CHECKED_BURN_DELEGATE_BURN_CHECKED_AMOUNT),
        "src_amount": (
            after_delegate_burn["src_amount"]
            - MULTISIG_CHECKED_BURN_DELEGATE_BURN_CHECKED_AMOUNT),
        "delegate": None, "delegated_amount": 0,
        "delegate_stale": stale}
    after_owner_burn = {
        **delegate_cleared,
        "supply": (delegate_cleared["supply"]
                   - MULTISIG_CHECKED_BURN_OWNER_BURN_AMOUNT),
        "src_amount": (
            delegate_cleared["src_amount"]
            - MULTISIG_CHECKED_BURN_OWNER_BURN_AMOUNT)}
    after_owner_burn_checked = {
        **after_owner_burn,
        "supply": (
            after_owner_burn["supply"]
            - MULTISIG_CHECKED_BURN_OWNER_BURN_CHECKED_AMOUNT),
        "src_amount": (
            after_owner_burn["src_amount"]
            - MULTISIG_CHECKED_BURN_OWNER_BURN_CHECKED_AMOUNT)}
    frozen = {**after_owner_burn_checked, "src_state": 2}
    reminted = {
        **after_owner_burn_checked,
        "supply": (after_owner_burn_checked["supply"]
                   + MULTISIG_CHECKED_BURN_REFUSAL_AMOUNT),
        "src_amount": (
            after_owner_burn_checked["src_amount"]
            + MULTISIG_CHECKED_BURN_REFUSAL_AMOUNT)}

    def mint_checked(signer_accounts, amount,
                     decimals=behavior.DECIMALS):
        return multisig_mint_checked_instruction(
            mint, src, multisig, signer_accounts, amount,
            token_program_id, decimals=decimals)

    def approve_checked(signer_accounts, amount,
                        decimals=behavior.DECIMALS):
        return multisig_approve_checked_instruction(
            src, mint, delegate, multisig,
            signer_accounts, amount, token_program_id,
            decimals=decimals)

    def burn(authority, signer_accounts, amount,
             authority_signer=False, checked=False,
             decimals=behavior.DECIMALS):
        return multisig_burn_instruction(
            src, mint, authority, signer_accounts,
            amount, token_program_id,
            authority_signer=authority_signer,
            checked=checked, decimals=decimals)

    def delegate_burn(amount, checked=False,
                      decimals=behavior.DECIMALS):
        return burn(delegate, [], amount,
                    authority_signer=True,
                    checked=checked, decimals=decimals)

    def owner_burn(signer_accounts, amount,
                   checked=False,
                   decimals=behavior.DECIMALS):
        return burn(multisig, signer_accounts, amount,
                    checked=checked, decimals=decimals)

    def freeze(signer_accounts, thaw=False):
        return multisig_freeze_instruction(
            src, mint, multisig, signer_accounts,
            token_program_id, thaw=thaw)

    refusal = MULTISIG_CHECKED_BURN_REFUSAL_AMOUNT
    wrong = behavior.DECIMALS - 1
    return [
        ("mint-checked-one-member",
         mint_checked([(a, True)],
                      MULTISIG_CHECKED_BURN_MINTED_AMOUNT),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), before),
        ("mint-checked-member-and-nonmember",
         mint_checked([(a, True), (mallory, True)],
                      MULTISIG_CHECKED_BURN_MINTED_AMOUNT),
         False, "a nonmember signature does not count "
                "toward the threshold",
         ("member_a", "mallory"), before),
        ("mint-checked-duplicate-member",
         mint_checked([(a, True), (a, True)],
                      MULTISIG_CHECKED_BURN_MINTED_AMOUNT),
         False, "one member listed twice is still one "
                "distinct member",
         ("member_a",), before),
        ("mint-checked-wrong-decimals",
         mint_checked([(a, True), (b, True)],
                      MULTISIG_CHECKED_BURN_MINTED_AMOUNT,
                      decimals=wrong),
         False, "the decimals byte does not match the "
                "mint, though two members signed",
         ("member_a", "member_b"), before),
        ("mint-checked-two-members",
         mint_checked([(a, True), (b, True)],
                      MULTISIG_CHECKED_BURN_MINTED_AMOUNT),
         True, None, ("member_a", "member_b"), minted),
        ("approve-checked-one-member",
         approve_checked(
             [(a, True)],
             MULTISIG_CHECKED_BURN_APPROVED_AMOUNT),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), minted),
        ("approve-checked-duplicate-member",
         approve_checked(
             [(b, True), (b, True)],
             MULTISIG_CHECKED_BURN_APPROVED_AMOUNT),
         False, "one member listed twice is still one "
                "distinct member",
         ("member_b",), minted),
        ("approve-checked-wrong-decimals",
         approve_checked(
             [(b, True), (c, True)],
             MULTISIG_CHECKED_BURN_APPROVED_AMOUNT,
             decimals=wrong),
         False, "the decimals byte does not match the "
                "mint, though two members signed",
         ("member_b", "member_c"), minted),
        ("approve-checked-two-members",
         approve_checked(
             [(a, True), (c, True)],
             MULTISIG_CHECKED_BURN_APPROVED_AMOUNT),
         True, None, ("member_a", "member_c"), approved),
        ("burn-by-delegate-over-delegated-amount",
         delegate_burn(
             MULTISIG_CHECKED_BURN_APPROVED_AMOUNT + 1),
         False, "amount exceeds the delegated amount, "
                "though the balance covers it",
         ("delegate",), approved),
        ("burn-by-delegate",
         delegate_burn(
             MULTISIG_CHECKED_BURN_DELEGATE_BURN_AMOUNT),
         True, None, ("delegate",), after_delegate_burn),
        ("burn-checked-by-delegate-wrong-decimals",
         delegate_burn(
             MULTISIG_CHECKED_BURN_DELEGATE_BURN_CHECKED_AMOUNT,
             checked=True, decimals=wrong),
         False, "the decimals byte does not match the "
                "mint",
         ("delegate",), after_delegate_burn),
        ("burn-checked-by-delegate-full-delegated-amount",
         delegate_burn(
             MULTISIG_CHECKED_BURN_DELEGATE_BURN_CHECKED_AMOUNT,
             checked=True),
         True, None, ("delegate",), delegate_cleared),
        ("burn-by-former-delegate",
         delegate_burn(refusal),
         False, "burning the full delegated amount "
                "cleared the delegate",
         ("delegate",), delegate_cleared),
        ("burn-one-member",
         owner_burn([(a, True)],
                    MULTISIG_CHECKED_BURN_OWNER_BURN_AMOUNT),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), delegate_cleared),
        ("burn-member-and-nonmember",
         owner_burn([(a, True), (mallory, True)],
                    MULTISIG_CHECKED_BURN_OWNER_BURN_AMOUNT),
         False, "a nonmember signature does not count "
                "toward the threshold",
         ("member_a", "mallory"), delegate_cleared),
        ("burn-duplicate-member",
         owner_burn([(c, True), (c, True)],
                    MULTISIG_CHECKED_BURN_OWNER_BURN_AMOUNT),
         False, "one member listed twice is still one "
                "distinct member",
         ("member_c",), delegate_cleared),
        ("burn-two-members",
         owner_burn([(a, True), (b, True)],
                    MULTISIG_CHECKED_BURN_OWNER_BURN_AMOUNT),
         True, None, ("member_a", "member_b"),
         after_owner_burn),
        ("burn-checked-one-member",
         owner_burn(
             [(b, True)],
             MULTISIG_CHECKED_BURN_OWNER_BURN_CHECKED_AMOUNT,
             checked=True),
         False, "one member is below the 2-of-3 threshold",
         ("member_b",), after_owner_burn),
        ("burn-checked-wrong-decimals",
         owner_burn(
             [(b, True), (c, True)],
             MULTISIG_CHECKED_BURN_OWNER_BURN_CHECKED_AMOUNT,
             checked=True, decimals=wrong),
         False, "the decimals byte does not match the "
                "mint, though two members signed",
         ("member_b", "member_c"), after_owner_burn),
        ("burn-checked-over-balance",
         owner_burn([(a, True), (c, True)],
                    after_owner_burn["src_amount"] + 1,
                    checked=True),
         False, "amount exceeds the source balance, "
                "though two members signed",
         ("member_a", "member_c"), after_owner_burn),
        ("burn-checked-two-members",
         owner_burn(
             [(b, True), (c, True)],
             MULTISIG_CHECKED_BURN_OWNER_BURN_CHECKED_AMOUNT,
             checked=True),
         True, None, ("member_b", "member_c"),
         after_owner_burn_checked),
        ("freeze-two-members",
         freeze([(a, True), (c, True)]),
         True, None, ("member_a", "member_c"), frozen),
        ("mint-checked-to-frozen",
         mint_checked([(a, True), (b, True)], refusal),
         False, "the destination account is frozen",
         ("member_a", "member_b"), frozen),
        ("burn-checked-while-frozen",
         owner_burn([(a, True), (b, True)], refusal,
                    checked=True),
         False, "the source account is frozen",
         ("member_a", "member_b"), frozen),
        ("thaw-two-members",
         freeze([(b, True), (c, True)], thaw=True),
         True, None, ("member_b", "member_c"),
         after_owner_burn_checked),
        ("mint-checked-other-two-members",
         mint_checked([(b, True), (c, True)], refusal),
         True, None, ("member_b", "member_c"), reminted),
    ]


def _multisig_checked_burn_leg(
        url, payer,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Checked variants and burns under a 2-of-3
    multisig on the validator.

    Setup creates a 355-byte multisig account, an
    extension-free mint naming the multisig as both
    mint and freeze authority, an empty source token
    account owned by the multisig, and a destination
    owned by a separate holder; two members mint the
    destination's pre-existing balance in setup. The
    multisig_checked_burn_cases sequence then runs
    as signed transactions with the validator payer
    as fee payer only; bytes and lamports of the
    multisig, mint, source, and destination are read
    back after every case and compared to the exact
    modeled state, refusals included. Run for both
    pinned token programs; the plain (non-ATA) token
    accounts are 165 bytes under each, since the mint
    carries no extensions. Burn under a multisig
    delegate, approving a different delegate over a
    set one, and mints carrying extensions are not
    exercised here."""
    token_key = chain.b58decode(token_program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    suffix = "-2022" if is_2022 else ""

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-checked-burn{suffix}-{name}"
            .encode()).digest())

    member_kps = {role: throwaway(role) for role in
                  ("member_a", "member_b", "member_c")}
    mallory = throwaway("mallory")
    holder = throwaway("holder")
    delegate = throwaway("delegate")
    account_kps = {
        role: throwaway(role)
        for role in ("multisig", "mint", "src", "dst")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"multisig": MULTISIG_LEN,
              "mint": behavior.MINT_LEN,
              "src": behavior.ACCOUNT_LEN,
              "dst": behavior.ACCOUNT_LEN}
    rents = {}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        rents[role] = rent
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, spaces[role])
            + token_key)])
    multisig = account_kps["multisig"].pubkey
    mint = account_kps["mint"].pubkey
    src = account_kps["src"].pubkey
    dst = account_kps["dst"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    send_step("initialize-multisig", [payer], [
        initialize_multisig_instruction(
            multisig, members, MULTISIG_M,
            token_program_id)])
    send_step("initialize-mint", [payer], [(
        token_key, [(mint, False, True)],
        bytes([20, behavior.DECIMALS]) + multisig
        + b"\x01" + multisig)])
    for step, account, owner in (
            ("initialize-src", src, multisig),
            ("initialize-dst", dst, holder.pubkey)):
        send_step(step, [payer], [(
            token_key,
            [(account, False, True), (mint, False, False)],
            bytes([18]) + owner)])
    send_step(
        "mint-dst-amount",
        [payer, member_kps["member_a"],
         member_kps["member_b"]], [
            multisig_mint_instruction(
                mint, dst, multisig,
                [(members[0], True), (members[1], True)],
                MULTISIG_CHECKED_BURN_DST_AMOUNT_BEFORE,
                token_program_id)])

    def modeled_state(model):
        return {
            "multisig": multisig_bytes(MULTISIG_M, members),
            "mint": behavior.encode_mint({
                "initialized": True,
                "decimals": behavior.DECIMALS,
                "supply": model["supply"],
                "mint_authority": multisig,
                "freeze_authority": multisig}),
            "src": behavior.encode_account({
                "initialized": True, "mint": mint,
                "owner": multisig,
                "amount": model["src_amount"],
                "delegate": delegate.pubkey
                    if model["delegate"] else None,
                "delegate_stale": delegate.pubkey
                    if model["delegate_stale"] else None,
                "state": model["src_state"],
                "is_native": None,
                "delegated_amount":
                    model["delegated_amount"],
                "close_authority": None}),
            "dst": behavior.encode_account({
                "initialized": True, "mint": mint,
                "owner": holder.pubkey,
                "amount": model["dst_amount"],
                "delegate": None, "state": 1,
                "is_native": None, "delegated_amount": 0,
                "close_authority": None}),
        }

    def modeled_lamports(model):
        return dict(rents)

    watched = {"multisig": multisig, "mint": mint,
               "src": src, "dst": dst}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    addresses = {
        "multisig": multisig, "mint": mint, "src": src,
        "dst": dst, "mallory": mallory.pubkey,
        "delegate": delegate.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    signer_kps = {**member_kps, "mallory": mallory,
                  "delegate": delegate}
    previous = snapshot()
    pre_model = {"supply":
                     MULTISIG_CHECKED_BURN_DST_AMOUNT_BEFORE,
                 "src_amount": 0,
                 "dst_amount":
                     MULTISIG_CHECKED_BURN_DST_AMOUNT_BEFORE,
                 "src_state": 1,
                 "delegate": None, "delegated_amount": 0,
                 "delegate_stale": None}
    pre_state_match = all(
        previous[role]
        == (modeled_lamports(pre_model)[role],
            modeled_state(pre_model)[role])
        for role in watched)
    rows = []
    for label, instruction, expect_ok, reason, signers, \
            model in multisig_checked_burn_cases(
                addresses, token_program_id):
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        expected_lamports = modeled_lamports(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == expected_lamports[role]
                for role in watched),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
    final = previous
    final_model = rows[-1]["model"]
    leg = {
        "note": "pinned "
                + ("Token-2022" if is_2022 else "SPL Token")
                + " bytes preloaded at its canonical id, "
                "as in the token legs; one 2-of-3 "
                "multisig account is mint authority, "
                "freeze authority, and source owner, so "
                "MintToChecked, ApproveChecked, Burn, "
                "and BurnChecked each need two distinct "
                "member signatures, and the checked "
                "forms also the mint's decimals byte. "
                "The approved single-key delegate burns "
                "within its delegated amount and clears "
                "by burning the remainder checked; "
                "owner burns drop the supply with the "
                "source; frozen, the source refuses "
                "MintToChecked in and BurnChecked out. "
                "The fee payer is a separate key and "
                "signs no case as a member. Burn under "
                "a multisig delegate, approving a "
                "different delegate over a set one, "
                "and mints carrying extensions are not "
                "exercised; not an audit",
        "token_program_id": token_program_id,
        "multisig_len": MULTISIG_LEN,
        "multisig_m": MULTISIG_M,
        "multisig_n": len(members),
        "members": [chain.b58encode(m) for m in members],
        "multisig_account": chain.b58encode(multisig),
        "mint": chain.b58encode(mint),
        "src": chain.b58encode(src),
        "dst": chain.b58encode(dst),
        "src_owner": chain.b58encode(multisig),
        "dst_owner": chain.b58encode(holder.pubkey),
        "holder_account": chain.b58encode(holder.pubkey),
        "delegate_account": chain.b58encode(delegate.pubkey),
        "minted_amount":
            MULTISIG_CHECKED_BURN_MINTED_AMOUNT,
        "approved_amount":
            MULTISIG_CHECKED_BURN_APPROVED_AMOUNT,
        "delegate_burn_amount":
            MULTISIG_CHECKED_BURN_DELEGATE_BURN_AMOUNT,
        "delegate_burn_checked_amount":
            MULTISIG_CHECKED_BURN_DELEGATE_BURN_CHECKED_AMOUNT,
        "owner_burn_amount":
            MULTISIG_CHECKED_BURN_OWNER_BURN_AMOUNT,
        "owner_burn_checked_amount":
            MULTISIG_CHECKED_BURN_OWNER_BURN_CHECKED_AMOUNT,
        "src_amount_before": 0,
        "dst_amount_before":
            MULTISIG_CHECKED_BURN_DST_AMOUNT_BEFORE,
        "supply_after": final_model["supply"],
        "src_amount_after": final_model["src_amount"],
        "dst_amount_after": final_model["dst_amount"],
        "delegate_after": final_model["delegate"],
        "delegated_amount_after":
            final_model["delegated_amount"],
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "multisig_bytes_match":
            final["multisig"][1]
            == multisig_bytes(MULTISIG_M, members),
        "mint_bytes_match":
            final["mint"][1]
            == modeled_state(final_model)["mint"],
        "src_bytes_match":
            final["src"][1]
            == modeled_state(final_model)["src"],
        "dst_bytes_match":
            final["dst"][1] == modeled_state(final_model)["dst"],
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "mint_decoded": behavior.decode_mint(final["mint"][1])
                        if final["mint"][1] else None,
        "src_decoded": behavior.decode_account(final["src"][1])
                       if final["src"][1] else None,
        "dst_decoded": behavior.decode_account(final["dst"][1])
                       if final["dst"][1] else None,
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["expect_ok"])
        and all(not r["unchanged"] for r in rows
                if r["expect_ok"])
        and leg["multisig_bytes_match"]
        and leg["mint_bytes_match"]
        and leg["src_bytes_match"]
        and leg["dst_bytes_match"]
        and final_model["delegate"] is None
        and final_model["delegated_amount"] == 0
        and final_model["src_state"] == 1
        and final_model["supply"]
            == final_model["src_amount"]
            + final_model["dst_amount"])
    return leg


# --- multisig delegate burn / replacement leg --------------------
# The two delegate shapes the earlier multisig legs
# named as not exercised, against each pinned token
# program in turn: Burn/BurnChecked under a multisig
# delegate, and approving a different delegate over a
# set one. The holder owns the funded source and is
# the mint and freeze authority. The holder first
# approves a single-key delegate, which burns part
# of its amount, then approves the 2-of-3 multisig
# as a different delegate over it: the replacement
# amount replaces, not adds to, the remaining
# delegated amount, and the former delegate can
# then neither burn nor transfer. Burn and
# BurnChecked under the multisig delegate need two
# distinct members, the checked form also the
# mint's decimals byte, and neither can exceed the
# remaining delegated amount; supply falls with the
# source on every burn. Frozen by the holder, the
# source refuses both burn forms under two members.
# Burning the full remaining delegated amount
# clears the multisig delegate, after which two
# members cannot burn as delegate; the holder
# approves the multisig again and a checked burn
# of the full amount clears it a second time.
# Refusals leave the multisig, mint, source, and
# destination bytes and lamports unchanged; the
# exact modeled bytes and lamports are compared
# after every case, including the stale delegate
# slot bytes after the delegate clears (the pinned
# SPL Token bytes leave them, Token-2022 zeroes
# them, as in the earlier legs). The ApproveChecked
# form of delegate replacement, a multisig owner
# approving a different delegate over a set one,
# and mints carrying extensions are not exercised.
MULTISIG_DELEGATE_BURN_SRC_AMOUNT = 1_000_000
MULTISIG_DELEGATE_BURN_DST_AMOUNT_BEFORE = 7
MULTISIG_DELEGATE_BURN_FIRST_APPROVED_AMOUNT = 300_000
MULTISIG_DELEGATE_BURN_FIRST_BURN_AMOUNT = 10_001
MULTISIG_DELEGATE_BURN_APPROVED_AMOUNT = 400_000
MULTISIG_DELEGATE_BURN_BURN_AMOUNT = 123_457
MULTISIG_DELEGATE_BURN_BURN_CHECKED_AMOUNT = 76_543
MULTISIG_DELEGATE_BURN_REMAINING_AMOUNT = (
    MULTISIG_DELEGATE_BURN_APPROVED_AMOUNT
    - MULTISIG_DELEGATE_BURN_BURN_AMOUNT
    - MULTISIG_DELEGATE_BURN_BURN_CHECKED_AMOUNT)
MULTISIG_DELEGATE_BURN_SECOND_APPROVED_AMOUNT = 50_000
MULTISIG_DELEGATE_BURN_REFUSAL_AMOUNT = 111_111


def multisig_delegate_burn_cases(
        addresses,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. The multisig is already
    initialized 2-of-3; the holder owns the source
    (funded) and destination (pre-existing balance),
    is the mint and freeze authority, and starts
    with no delegate set. Model is the exact state
    after the case: supply, source and destination
    amounts, source state (1 initialized, 2 frozen),
    which key holds the delegate field
    ("first_delegate", "multisig", or None), the
    remaining delegated amount, and the stale
    delegate slot bytes after the delegate clears
    (the pinned SPL Token bytes leave the cleared
    delegate pubkey in the slot, Token-2022 zeroes
    it, as in the behavior model). Each refusal
    differs from a succeeding instruction in one
    respect -- replaced or cleared delegate, signer
    set, repetition, delegated cap, decimals byte,
    or frozen state -- so the refusal is
    attributable to that one difference."""
    members = [addresses[role] for role in
               ("member_a", "member_b", "member_c")]
    a, b, c = members
    multisig = addresses["multisig"]
    mint, src, dst = (addresses["mint"], addresses["src"],
                      addresses["dst"])
    holder = addresses["holder"]
    first = addresses["first_delegate"]
    mallory = addresses["mallory"]
    stale = ("multisig"
             if token_program_id
             == behavior.TOKEN_PROGRAM_ID else None)
    supply = (MULTISIG_DELEGATE_BURN_SRC_AMOUNT
              + MULTISIG_DELEGATE_BURN_DST_AMOUNT_BEFORE)
    before = {"supply": supply,
              "src_amount":
                  MULTISIG_DELEGATE_BURN_SRC_AMOUNT,
              "dst_amount":
                  MULTISIG_DELEGATE_BURN_DST_AMOUNT_BEFORE,
              "src_state": 1,
              "delegate": None, "delegated_amount": 0,
              "delegate_stale": None}
    first_approved = {
        **before, "delegate": "first_delegate",
        "delegated_amount":
            MULTISIG_DELEGATE_BURN_FIRST_APPROVED_AMOUNT}
    after_first_burn = {
        **first_approved,
        "supply": (supply
                   - MULTISIG_DELEGATE_BURN_FIRST_BURN_AMOUNT),
        "src_amount": (
            MULTISIG_DELEGATE_BURN_SRC_AMOUNT
            - MULTISIG_DELEGATE_BURN_FIRST_BURN_AMOUNT),
        "delegated_amount": (
            MULTISIG_DELEGATE_BURN_FIRST_APPROVED_AMOUNT
            - MULTISIG_DELEGATE_BURN_FIRST_BURN_AMOUNT)}
    replaced = {
        **after_first_burn, "delegate": "multisig",
        "delegated_amount":
            MULTISIG_DELEGATE_BURN_APPROVED_AMOUNT}
    after_burn = {
        **replaced,
        "supply": (replaced["supply"]
                   - MULTISIG_DELEGATE_BURN_BURN_AMOUNT),
        "src_amount": (replaced["src_amount"]
                       - MULTISIG_DELEGATE_BURN_BURN_AMOUNT),
        "delegated_amount": (
            MULTISIG_DELEGATE_BURN_APPROVED_AMOUNT
            - MULTISIG_DELEGATE_BURN_BURN_AMOUNT)}
    after_burn_checked = {
        **after_burn,
        "supply": (
            after_burn["supply"]
            - MULTISIG_DELEGATE_BURN_BURN_CHECKED_AMOUNT),
        "src_amount": (
            after_burn["src_amount"]
            - MULTISIG_DELEGATE_BURN_BURN_CHECKED_AMOUNT),
        "delegated_amount":
            MULTISIG_DELEGATE_BURN_REMAINING_AMOUNT}
    frozen = {**after_burn_checked, "src_state": 2}
    cleared = {
        **after_burn_checked,
        "supply": (
            after_burn_checked["supply"]
            - MULTISIG_DELEGATE_BURN_REMAINING_AMOUNT),
        "src_amount": (
            after_burn_checked["src_amount"]
            - MULTISIG_DELEGATE_BURN_REMAINING_AMOUNT),
        "delegate": None, "delegated_amount": 0,
        "delegate_stale": stale}
    reapproved = {
        **cleared, "delegate": "multisig",
        "delegated_amount":
            MULTISIG_DELEGATE_BURN_SECOND_APPROVED_AMOUNT,
        "delegate_stale": None}
    cleared_again = {
        **reapproved,
        "supply": (
            reapproved["supply"]
            - MULTISIG_DELEGATE_BURN_SECOND_APPROVED_AMOUNT),
        "src_amount": (
            reapproved["src_amount"]
            - MULTISIG_DELEGATE_BURN_SECOND_APPROVED_AMOUNT),
        "delegate": None, "delegated_amount": 0,
        "delegate_stale": stale}

    def approve(delegate, amount):
        return multisig_approve_instruction(
            src, delegate, holder, amount,
            token_program_id)

    def first_burn(amount):
        return multisig_burn_instruction(
            src, mint, first, [], amount,
            token_program_id, authority_signer=True)

    def multisig_burn(signer_accounts, amount,
                      checked=False,
                      decimals=behavior.DECIMALS):
        return multisig_burn_instruction(
            src, mint, multisig, signer_accounts,
            amount, token_program_id, checked=checked,
            decimals=decimals)

    def freeze(thaw=False):
        return multisig_freeze_instruction(
            src, mint, holder, [(holder, True)],
            token_program_id, thaw=thaw)

    refusal = MULTISIG_DELEGATE_BURN_REFUSAL_AMOUNT
    wrong = behavior.DECIMALS - 1
    return [
        ("approve-first-delegate",
         approve(first,
                 MULTISIG_DELEGATE_BURN_FIRST_APPROVED_AMOUNT),
         True, None, ("holder",), first_approved),
        ("burn-by-first-delegate",
         first_burn(MULTISIG_DELEGATE_BURN_FIRST_BURN_AMOUNT),
         True, None, ("first_delegate",),
         after_first_burn),
        ("approve-multisig-delegate-replaces-first",
         approve(multisig,
                 MULTISIG_DELEGATE_BURN_APPROVED_AMOUNT),
         True, None, ("holder",), replaced),
        ("burn-by-former-first-delegate",
         first_burn(refusal),
         False, "approving the multisig replaced the "
                "single-key delegate",
         ("first_delegate",), replaced),
        ("transfer-by-former-first-delegate",
         multisig_transfer_instruction(
             src, mint, dst, first, [(first, True)],
             refusal, token_program_id),
         False, "approving the multisig replaced the "
                "single-key delegate",
         ("first_delegate",), replaced),
        ("burn-one-member",
         multisig_burn([(a, True)],
                       MULTISIG_DELEGATE_BURN_BURN_AMOUNT),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), replaced),
        ("burn-member-and-nonmember",
         multisig_burn([(a, True), (mallory, True)],
                       MULTISIG_DELEGATE_BURN_BURN_AMOUNT),
         False, "a nonmember signature does not count "
                "toward the threshold",
         ("member_a", "mallory"), replaced),
        ("burn-duplicate-member",
         multisig_burn([(b, True), (b, True)],
                       MULTISIG_DELEGATE_BURN_BURN_AMOUNT),
         False, "one member listed twice is still one "
                "distinct member",
         ("member_b",), replaced),
        ("burn-over-delegated-amount",
         multisig_burn(
             [(a, True), (b, True)],
             MULTISIG_DELEGATE_BURN_APPROVED_AMOUNT + 1),
         False, "amount exceeds the delegated amount, "
                "though the balance covers it and the "
                "replacement did not add to the former "
                "delegate's remaining amount",
         ("member_a", "member_b"), replaced),
        ("burn-two-members",
         multisig_burn([(a, True), (b, True)],
                       MULTISIG_DELEGATE_BURN_BURN_AMOUNT),
         True, None, ("member_a", "member_b"), after_burn),
        ("burn-checked-one-member",
         multisig_burn(
             [(c, True)],
             MULTISIG_DELEGATE_BURN_BURN_CHECKED_AMOUNT,
             checked=True),
         False, "one member is below the 2-of-3 threshold",
         ("member_c",), after_burn),
        ("burn-checked-wrong-decimals",
         multisig_burn(
             [(b, True), (c, True)],
             MULTISIG_DELEGATE_BURN_BURN_CHECKED_AMOUNT,
             checked=True, decimals=wrong),
         False, "the decimals byte does not match the "
                "mint, though two members signed",
         ("member_b", "member_c"), after_burn),
        ("burn-checked-two-members",
         multisig_burn(
             [(b, True), (c, True)],
             MULTISIG_DELEGATE_BURN_BURN_CHECKED_AMOUNT,
             checked=True),
         True, None, ("member_b", "member_c"),
         after_burn_checked),
        ("freeze-by-holder",
         freeze(), True, None, ("holder",), frozen),
        ("burn-while-frozen",
         multisig_burn([(a, True), (c, True)], refusal),
         False, "the source account is frozen",
         ("member_a", "member_c"), frozen),
        ("burn-checked-while-frozen",
         multisig_burn([(a, True), (b, True)], refusal,
                       checked=True),
         False, "the source account is frozen",
         ("member_a", "member_b"), frozen),
        ("thaw-by-holder",
         freeze(thaw=True), True, None, ("holder",),
         after_burn_checked),
        ("burn-full-delegated-amount-two-members",
         multisig_burn(
             [(a, True), (c, True)],
             MULTISIG_DELEGATE_BURN_REMAINING_AMOUNT),
         True, None, ("member_a", "member_c"), cleared),
        ("burn-by-former-multisig-delegate",
         multisig_burn([(a, True), (b, True)], refusal),
         False, "burning the full delegated amount "
                "cleared the multisig delegate",
         ("member_a", "member_b"), cleared),
        ("approve-multisig-delegate-again",
         approve(
             multisig,
             MULTISIG_DELEGATE_BURN_SECOND_APPROVED_AMOUNT),
         True, None, ("holder",), reapproved),
        ("burn-checked-full-delegated-amount-two-members",
         multisig_burn(
             [(a, True), (b, True)],
             MULTISIG_DELEGATE_BURN_SECOND_APPROVED_AMOUNT,
             checked=True),
         True, None, ("member_a", "member_b"),
         cleared_again),
    ]


def _multisig_delegate_burn_leg(
        url, payer,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Burn under a multisig delegate, and approving
    it over a set single-key delegate, on the
    validator.

    Setup creates a 355-byte multisig account, an
    extension-free mint naming the holder as both
    mint and freeze authority, a source token
    account owned by the holder and minted the
    funded balance in setup, and a destination
    owned by the holder with a pre-existing
    balance. The multisig_delegate_burn_cases
    sequence then runs as signed transactions with
    the validator payer as fee payer only; bytes
    and lamports of the multisig, mint, source, and
    destination are read back after every case and
    compared to the exact modeled state, refusals
    included. Run for both pinned token programs;
    the plain (non-ATA) token accounts are 165
    bytes under each, since the mint carries no
    extensions. The ApproveChecked form of delegate
    replacement, a multisig owner approving a
    different delegate over a set one, and mints
    carrying extensions are not exercised here."""
    token_key = chain.b58decode(token_program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    suffix = "-2022" if is_2022 else ""

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-delegate-burn{suffix}-{name}"
            .encode()).digest())

    member_kps = {role: throwaway(role) for role in
                  ("member_a", "member_b", "member_c")}
    mallory = throwaway("mallory")
    holder = throwaway("holder")
    first_delegate = throwaway("first_delegate")
    account_kps = {
        role: throwaway(role)
        for role in ("multisig", "mint", "src", "dst")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"multisig": MULTISIG_LEN,
              "mint": behavior.MINT_LEN,
              "src": behavior.ACCOUNT_LEN,
              "dst": behavior.ACCOUNT_LEN}
    rents = {}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        rents[role] = rent
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, spaces[role])
            + token_key)])
    multisig = account_kps["multisig"].pubkey
    mint = account_kps["mint"].pubkey
    src = account_kps["src"].pubkey
    dst = account_kps["dst"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    send_step("initialize-multisig", [payer], [
        initialize_multisig_instruction(
            multisig, members, MULTISIG_M,
            token_program_id)])
    send_step("initialize-mint", [payer], [(
        token_key, [(mint, False, True)],
        bytes([20, behavior.DECIMALS]) + holder.pubkey
        + b"\x01" + holder.pubkey)])
    for step, account in (("initialize-src", src),
                          ("initialize-dst", dst)):
        send_step(step, [payer], [(
            token_key,
            [(account, False, True), (mint, False, False)],
            bytes([18]) + holder.pubkey)])
    for step, account, amount in (
            ("mint-src-amount", src,
             MULTISIG_DELEGATE_BURN_SRC_AMOUNT),
            ("mint-dst-amount", dst,
             MULTISIG_DELEGATE_BURN_DST_AMOUNT_BEFORE)):
        send_step(step, [payer, holder], [
            multisig_mint_instruction(
                mint, account, holder.pubkey, [], amount,
                token_program_id, authority_signer=True)])

    delegate_keys = {"first_delegate": first_delegate.pubkey,
                     "multisig": multisig}

    def modeled_state(model):
        return {
            "multisig": multisig_bytes(MULTISIG_M, members),
            "mint": behavior.encode_mint({
                "initialized": True,
                "decimals": behavior.DECIMALS,
                "supply": model["supply"],
                "mint_authority": holder.pubkey,
                "freeze_authority": holder.pubkey}),
            "src": behavior.encode_account({
                "initialized": True, "mint": mint,
                "owner": holder.pubkey,
                "amount": model["src_amount"],
                "delegate": delegate_keys.get(
                    model["delegate"]),
                "delegate_stale": delegate_keys.get(
                    model["delegate_stale"]),
                "state": model["src_state"],
                "is_native": None,
                "delegated_amount":
                    model["delegated_amount"],
                "close_authority": None}),
            "dst": behavior.encode_account({
                "initialized": True, "mint": mint,
                "owner": holder.pubkey,
                "amount": model["dst_amount"],
                "delegate": None, "state": 1,
                "is_native": None, "delegated_amount": 0,
                "close_authority": None}),
        }

    def modeled_lamports(model):
        return dict(rents)

    watched = {"multisig": multisig, "mint": mint,
               "src": src, "dst": dst}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    addresses = {
        "multisig": multisig, "mint": mint, "src": src,
        "dst": dst, "holder": holder.pubkey,
        "first_delegate": first_delegate.pubkey,
        "mallory": mallory.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    signer_kps = {**member_kps, "mallory": mallory,
                  "holder": holder,
                  "first_delegate": first_delegate}
    previous = snapshot()
    pre_model = {"supply": (
                     MULTISIG_DELEGATE_BURN_SRC_AMOUNT
                     + MULTISIG_DELEGATE_BURN_DST_AMOUNT_BEFORE),
                 "src_amount":
                     MULTISIG_DELEGATE_BURN_SRC_AMOUNT,
                 "dst_amount":
                     MULTISIG_DELEGATE_BURN_DST_AMOUNT_BEFORE,
                 "src_state": 1,
                 "delegate": None, "delegated_amount": 0,
                 "delegate_stale": None}
    pre_state_match = all(
        previous[role]
        == (modeled_lamports(pre_model)[role],
            modeled_state(pre_model)[role])
        for role in watched)
    rows = []
    for label, instruction, expect_ok, reason, signers, \
            model in multisig_delegate_burn_cases(
                addresses, token_program_id):
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        expected_lamports = modeled_lamports(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == expected_lamports[role]
                for role in watched),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
    final = previous
    final_model = rows[-1]["model"]
    leg = {
        "note": "pinned "
                + ("Token-2022" if is_2022 else "SPL Token")
                + " bytes preloaded at its canonical id, "
                "as in the token legs; the holder "
                "approves a single-key delegate, which "
                "burns, then approves one 2-of-3 "
                "multisig as a different delegate over "
                "it, replacing the remaining delegated "
                "amount, so the former delegate can "
                "neither burn nor transfer. Burn and "
                "BurnChecked under the multisig "
                "delegate need two distinct member "
                "signatures, the checked form also the "
                "mint's decimals byte, and neither "
                "exceeds the delegated amount; frozen, "
                "both burn forms are refused. Burning "
                "the full delegated amount clears the "
                "multisig delegate, and a re-approved "
                "multisig delegate clears again on a "
                "full checked burn. The fee payer is a "
                "separate key and signs no case as a "
                "member. The ApproveChecked form of "
                "delegate replacement, a multisig "
                "owner approving a different delegate "
                "over a set one, and mints carrying "
                "extensions are not exercised; not an "
                "audit",
        "token_program_id": token_program_id,
        "multisig_len": MULTISIG_LEN,
        "multisig_m": MULTISIG_M,
        "multisig_n": len(members),
        "members": [chain.b58encode(m) for m in members],
        "multisig_account": chain.b58encode(multisig),
        "mint": chain.b58encode(mint),
        "src": chain.b58encode(src),
        "dst": chain.b58encode(dst),
        "src_owner": chain.b58encode(holder.pubkey),
        "dst_owner": chain.b58encode(holder.pubkey),
        "holder_account": chain.b58encode(holder.pubkey),
        "first_delegate_account":
            chain.b58encode(first_delegate.pubkey),
        "multisig_delegate_account":
            chain.b58encode(multisig),
        "first_approved_amount":
            MULTISIG_DELEGATE_BURN_FIRST_APPROVED_AMOUNT,
        "first_burn_amount":
            MULTISIG_DELEGATE_BURN_FIRST_BURN_AMOUNT,
        "approved_amount":
            MULTISIG_DELEGATE_BURN_APPROVED_AMOUNT,
        "burn_amount": MULTISIG_DELEGATE_BURN_BURN_AMOUNT,
        "burn_checked_amount":
            MULTISIG_DELEGATE_BURN_BURN_CHECKED_AMOUNT,
        "second_approved_amount":
            MULTISIG_DELEGATE_BURN_SECOND_APPROVED_AMOUNT,
        "src_amount_before":
            MULTISIG_DELEGATE_BURN_SRC_AMOUNT,
        "dst_amount_before":
            MULTISIG_DELEGATE_BURN_DST_AMOUNT_BEFORE,
        "supply_after": final_model["supply"],
        "src_amount_after": final_model["src_amount"],
        "dst_amount_after": final_model["dst_amount"],
        "delegate_after": final_model["delegate"],
        "delegated_amount_after":
            final_model["delegated_amount"],
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "multisig_bytes_match":
            final["multisig"][1]
            == multisig_bytes(MULTISIG_M, members),
        "mint_bytes_match":
            final["mint"][1]
            == modeled_state(final_model)["mint"],
        "src_bytes_match":
            final["src"][1]
            == modeled_state(final_model)["src"],
        "dst_bytes_match":
            final["dst"][1] == modeled_state(final_model)["dst"],
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "mint_decoded": behavior.decode_mint(final["mint"][1])
                        if final["mint"][1] else None,
        "src_decoded": behavior.decode_account(final["src"][1])
                       if final["src"][1] else None,
        "dst_decoded": behavior.decode_account(final["dst"][1])
                       if final["dst"][1] else None,
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["expect_ok"])
        and all(not r["unchanged"] for r in rows
                if r["expect_ok"])
        and leg["multisig_bytes_match"]
        and leg["mint_bytes_match"]
        and leg["src_bytes_match"]
        and leg["dst_bytes_match"]
        and final_model["delegate"] is None
        and final_model["delegated_amount"] == 0
        and final_model["src_state"] == 1
        and final_model["supply"]
            == final_model["src_amount"]
            + final_model["dst_amount"])
    return leg



# --- multisig native (wrapped SOL) leg ---------------------------
# The native-account surface the earlier multisig legs
# did not sample, against each pinned token program in
# turn -- and the one leg where the two programs do not
# agree, pinned as observed rather than smoothed over.
# A 2-of-3 multisig is named owner of a source account
# initialized against the native mint
# (So11111111111111111111111111111111111111112) and a
# holder owns the destination native account; both are
# created holding rent plus a balance above it. The
# pinned SPL Token bytes special-case the native mint
# id: InitializeAccount3 sets is_native to the rent
# reserve and the amount to the lamports above it, a
# plain lamport top-up from the holder does not move
# the amount until SyncNative (data [17], no signer
# accounts at all) credits it, plain Transfer (data
# [3, amount], no mint account listed -- the unchecked
# form the earlier legs never sampled under a multisig)
# needs two distinct members and moves lamports with
# the amount, and CloseAccount under two members
# closes the source with its balance still in it, the
# whole lamport balance landing in the rent
# destination -- the close-with-balance only a native
# account allows. The pinned Token-2022 bytes refuse
# the same InitializeAccount3 against the native mint
# with IncorrectProgramId, so its source and
# destination never initialize: the top-ups still land
# as bare lamports, and SyncNative, plain Transfer,
# and CloseAccount are then refused UninitializedAccount
# however many members sign. SyncNative on a
# non-native account is refused by both. The native
# mint account itself is not preloaded locally; the
# SPL leg initializes by mint id alone, and what the
# Token-2022 bytes would do with a mainnet-shaped
# native mint account present is not sampled here.
# Refusals leave the multisig, mint, source,
# destination, non-native account, holder, and rent
# destination bytes and lamports unchanged; exact
# modeled bytes and lamports are compared after every
# case. A close authority over a native account,
# TransferChecked of a native balance, and mints
# carrying extensions are not exercised.
NATIVE_MINT_ID = "So11111111111111111111111111111111111111112"
MULTISIG_NATIVE_SRC_AMOUNT = 1_000_000
MULTISIG_NATIVE_DST_AMOUNT_BEFORE = 7
MULTISIG_NATIVE_OTHER_AMOUNT = 500
MULTISIG_NATIVE_SRC_TOPUP = 250_000
MULTISIG_NATIVE_DST_TOPUP = 50_001
MULTISIG_NATIVE_TRANSFER_AMOUNT = 123_457
MULTISIG_NATIVE_REFUSAL_AMOUNT = 111_111
MULTISIG_NATIVE_HOLDER_LAMPORTS = 2_000_000


def initialize_native_account_instruction(
        account, owner,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """InitializeAccount3 against the native mint.
    Pure. Data is [18] plus the owner pubkey; the
    native mint account is listed readonly and need
    not sign. Whether the pinned bytes accept it is
    the leg's question, not this builder's."""
    return (chain.b58decode(token_program_id),
            [(account, False, True),
             (chain.b58decode(NATIVE_MINT_ID), False, False)],
            bytes([18]) + owner)


def multisig_sync_native_instruction(
        account,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """SyncNative instruction tuple. Pure. The account
    alone, writable, data [17]: no authority or signer
    accounts are listed, so whoever pays the fee can
    sync anyone's native account."""
    return (chain.b58decode(token_program_id),
            [(account, False, True)],
            bytes([17]))


def multisig_plain_transfer_instruction(
        src, dst, authority, signer_accounts, amount,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Plain Transfer instruction tuple. Pure. No mint
    account and no decimals byte, unlike
    multisig_transfer_instruction's TransferChecked;
    signer_accounts is [(pubkey, signer)] listed after
    the authority multisig account, unsigned itself."""
    return (chain.b58decode(token_program_id),
            [(src, False, True), (dst, False, True),
             (authority, False, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([3]) + struct.pack("<Q", amount))


def multisig_native_cases(
        addresses,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. The multisig account exists
    uninitialized; the source and destination accounts
    exist holding rent plus the modeled lamports above
    it, uninitialized; the non-native account is
    initialized under the holder with its amount
    minted in setup, and the holder holds the modeled
    lamport balance. Model is the exact state after
    the case: whether the multisig, source, and
    destination are initialized, source and destination
    amounts, lamports above rent in each (the rent
    itself is read from the validator by the leg, so
    the pure model carries only the excess), the
    holder's lamports spent on top-ups, and whether
    the source is closed. The two pinned programs
    diverge at native initialization, so expect_ok and
    the model are program-dependent from that case on:
    under Token-2022 the source and destination stay
    uninitialized and every token instruction on them
    is refused, while the lamport top-ups still land.
    Each refusal differs from a succeeding instruction
    in one respect -- native against non-native,
    signer set, repetition, balance, or the program's
    native-mint handling -- so the refusal is
    attributable to that one difference."""
    members = [addresses[role] for role in
               ("member_a", "member_b", "member_c")]
    a, b, c = members
    multisig = addresses["multisig"]
    src, dst, other = (addresses["src"], addresses["dst"],
                       addresses["other"])
    holder = addresses["holder"]
    mallory = addresses["mallory"]
    rent_destination = addresses["rent_destination"]
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    before = {"multisig_initialized": False,
              "src_initialized": False,
              "dst_initialized": False,
              "src_amount": 0, "dst_amount": 0,
              "src_lamports_above_rent":
                  MULTISIG_NATIVE_SRC_AMOUNT,
              "dst_lamports_above_rent":
                  MULTISIG_NATIVE_DST_AMOUNT_BEFORE,
              "holder_lamports_spent": 0,
              "src_closed": False}
    live = {**before, "multisig_initialized": True}
    if is_2022:
        # Native initialization is refused, so the
        # source and destination amounts stay zero and
        # uninitialized whatever follows; only the
        # lamport top-ups move modeled state.
        src_live = dst_live = synced = transferred = live
        dst_synced = {
            **live,
            "src_lamports_above_rent":
                MULTISIG_NATIVE_SRC_AMOUNT
                + MULTISIG_NATIVE_SRC_TOPUP,
            "dst_lamports_above_rent":
                MULTISIG_NATIVE_DST_AMOUNT_BEFORE
                + MULTISIG_NATIVE_DST_TOPUP,
            "holder_lamports_spent":
                MULTISIG_NATIVE_SRC_TOPUP
                + MULTISIG_NATIVE_DST_TOPUP}
        topped = {
            **live,
            "src_lamports_above_rent":
                MULTISIG_NATIVE_SRC_AMOUNT
                + MULTISIG_NATIVE_SRC_TOPUP,
            "holder_lamports_spent":
                MULTISIG_NATIVE_SRC_TOPUP}
        dst_topped = dst_synced
        closed = dst_synced
    else:
        src_live = {**live, "src_initialized": True,
                    "src_amount":
                        MULTISIG_NATIVE_SRC_AMOUNT}
        dst_live = {**src_live, "dst_initialized": True,
                    "dst_amount":
                        MULTISIG_NATIVE_DST_AMOUNT_BEFORE}
        topped = {
            **dst_live,
            "src_lamports_above_rent":
                MULTISIG_NATIVE_SRC_AMOUNT
                + MULTISIG_NATIVE_SRC_TOPUP,
            "holder_lamports_spent":
                MULTISIG_NATIVE_SRC_TOPUP}
        synced = {
            **topped,
            "src_amount": MULTISIG_NATIVE_SRC_AMOUNT
            + MULTISIG_NATIVE_SRC_TOPUP}
        transferred = {
            **synced,
            "src_amount": synced["src_amount"]
            - MULTISIG_NATIVE_TRANSFER_AMOUNT,
            "dst_amount": synced["dst_amount"]
            + MULTISIG_NATIVE_TRANSFER_AMOUNT,
            "src_lamports_above_rent":
                synced["src_lamports_above_rent"]
                - MULTISIG_NATIVE_TRANSFER_AMOUNT,
            "dst_lamports_above_rent":
                synced["dst_lamports_above_rent"]
                + MULTISIG_NATIVE_TRANSFER_AMOUNT}
        dst_topped = {
            **transferred,
            "dst_lamports_above_rent":
                transferred["dst_lamports_above_rent"]
                + MULTISIG_NATIVE_DST_TOPUP,
            "holder_lamports_spent":
                MULTISIG_NATIVE_SRC_TOPUP
                + MULTISIG_NATIVE_DST_TOPUP}
        dst_synced = {
            **dst_topped,
            "dst_amount": dst_topped["dst_amount"]
            + MULTISIG_NATIVE_DST_TOPUP}
        closed = {**dst_synced, "src_closed": True}

    def topup(account, amount):
        return (chain.b58decode(SYSTEM_PROGRAM),
                [(holder, True, True), (account, False, True)],
                struct.pack("<IQ", 2, amount))

    def transfer(signer_accounts, amount):
        return multisig_plain_transfer_instruction(
            src, dst, multisig, signer_accounts, amount,
            token_program_id)

    def close(signer_accounts):
        return multisig_close_instruction(
            src, rent_destination, multisig,
            signer_accounts, token_program_id)

    refusal = MULTISIG_NATIVE_REFUSAL_AMOUNT
    uninitialized = ("the account never initialized: "
                     "the pinned Token-2022 bytes refuse "
                     "the native mint")
    return [
        ("initialize-multisig",
         initialize_multisig_instruction(
             multisig, members, MULTISIG_M,
             token_program_id),
         True, None, (), live),
        ("initialize-src-native-owner-multisig",
         initialize_native_account_instruction(
             src, multisig, token_program_id),
         not is_2022,
         "the pinned Token-2022 bytes refuse "
         "InitializeAccount3 against the native mint"
         if is_2022 else None,
         (), src_live),
        ("initialize-dst-native-owner-holder",
         initialize_native_account_instruction(
             dst, holder, token_program_id),
         not is_2022,
         "the pinned Token-2022 bytes refuse "
         "InitializeAccount3 against the native mint"
         if is_2022 else None,
         (), dst_live),
        ("sync-non-native-account",
         multisig_sync_native_instruction(
             other, token_program_id),
         False, "SyncNative is refused on a non-native "
                "account",
         (), dst_live),
        ("topup-src-lamports-by-holder",
         topup(src, MULTISIG_NATIVE_SRC_TOPUP),
         True, None, ("holder",), topped),
        ("sync-src-without-member-signature",
         multisig_sync_native_instruction(
             src, token_program_id),
         not is_2022,
         uninitialized if is_2022 else None,
         (), synced if not is_2022 else topped),
        ("transfer-plain-one-member",
         transfer([(a, True)], refusal),
         False, uninitialized if is_2022 else
         "one member is below the 2-of-3 threshold",
         ("member_a",), synced if not is_2022 else topped),
        ("transfer-plain-member-and-nonmember",
         transfer([(a, True), (mallory, True)], refusal),
         False, uninitialized if is_2022 else
         "a nonmember signature does not count toward "
         "the threshold",
         ("member_a", "mallory"),
         synced if not is_2022 else topped),
        ("transfer-plain-duplicate-member",
         transfer([(b, True), (b, True)], refusal),
         False, uninitialized if is_2022 else
         "one member listed twice is still one "
         "distinct member",
         ("member_b",), synced if not is_2022 else topped),
        ("transfer-plain-over-balance-two-members",
         transfer([(a, True), (b, True)],
                  MULTISIG_NATIVE_SRC_AMOUNT
                  + MULTISIG_NATIVE_SRC_TOPUP + 1),
         False, uninitialized if is_2022 else
         "amount exceeds the synced native balance, "
         "though two members signed",
         ("member_a", "member_b"),
         synced if not is_2022 else topped),
        ("transfer-plain-two-members",
         transfer([(b, True), (c, True)],
                  MULTISIG_NATIVE_TRANSFER_AMOUNT),
         not is_2022,
         uninitialized if is_2022 else None,
         ("member_b", "member_c"),
         transferred if not is_2022 else topped),
        ("topup-dst-lamports-by-holder",
         topup(dst, MULTISIG_NATIVE_DST_TOPUP),
         True, None, ("holder",), dst_topped),
        ("sync-dst-without-owner-signature",
         multisig_sync_native_instruction(
             dst, token_program_id),
         not is_2022,
         uninitialized if is_2022 else None,
         (), dst_synced),
        ("close-one-member",
         close([(a, True)]),
         False, uninitialized if is_2022 else
         "one member is below the 2-of-3 threshold",
         ("member_a",), dst_synced),
        ("close-two-members-with-balance",
         close([(a, True), (c, True)]),
         not is_2022,
         uninitialized if is_2022 else None,
         ("member_a", "member_c"), closed),
    ]


def _multisig_native_leg(
        url, payer,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Native (wrapped SOL) account under a multisig
    owner, on the validator.

    Setup creates a 355-byte multisig account
    (uninitialized; the cases initialize it), source
    and destination accounts holding rent plus a
    balance above it (uninitialized; the cases
    initialize them against the native mint), an
    extension-free mint and a non-native account under
    the holder with its amount minted in setup, and
    funds the holder with lamports for the top-ups.
    The multisig_native_cases sequence then runs as
    signed transactions with the validator payer as
    fee payer only; bytes and lamports of the
    multisig, mint, source, destination, non-native
    account, holder, and rent destination are read
    back after every case and compared to the exact
    modeled state, refusals included. Run for both
    pinned token programs; the modeled outcomes
    diverge where the pinned bytes do, at native
    initialization. The native mint account is not
    preloaded locally. A close authority over a native
    account, TransferChecked of a native balance, and
    mints carrying extensions are not exercised here."""
    token_key = chain.b58decode(token_program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    native_key = chain.b58decode(NATIVE_MINT_ID)
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    suffix = "-2022" if is_2022 else ""

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-native{suffix}-{name}"
            .encode()).digest())

    member_kps = {role: throwaway(role) for role in
                  ("member_a", "member_b", "member_c")}
    mallory = throwaway("mallory")
    holder = throwaway("holder")
    rent_destination = throwaway("rent-destination")
    account_kps = {
        role: throwaway(role)
        for role in ("multisig", "mint", "src", "dst",
                     "other")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"multisig": MULTISIG_LEN,
              "mint": behavior.MINT_LEN,
              "src": behavior.ACCOUNT_LEN,
              "dst": behavior.ACCOUNT_LEN,
              "other": behavior.ACCOUNT_LEN}
    above_rent = {"multisig": 0, "mint": 0,
                  "src": MULTISIG_NATIVE_SRC_AMOUNT,
                  "dst": MULTISIG_NATIVE_DST_AMOUNT_BEFORE,
                  "other": 0}
    rents = {}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        rents[role] = rent
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0,
                        rent + above_rent[role],
                        spaces[role])
            + token_key)])
    multisig = account_kps["multisig"].pubkey
    mint = account_kps["mint"].pubkey
    src = account_kps["src"].pubkey
    dst = account_kps["dst"].pubkey
    other = account_kps["other"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    send_step("fund-holder", [payer], [(
        system_key,
        [(payer.pubkey, True, True),
         (holder.pubkey, False, True)],
        struct.pack("<IQ", 2,
                    MULTISIG_NATIVE_HOLDER_LAMPORTS))])
    send_step("initialize-mint", [payer], [(
        token_key, [(mint, False, True)],
        bytes([20, behavior.DECIMALS]) + holder.pubkey
        + b"\x00")])
    send_step("initialize-other", [payer], [(
        token_key,
        [(other, False, True), (mint, False, False)],
        bytes([18]) + holder.pubkey)])
    send_step("mint-other-amount", [payer, holder], [
        multisig_mint_instruction(
            mint, other, holder.pubkey, [],
            MULTISIG_NATIVE_OTHER_AMOUNT,
            token_program_id, authority_signer=True)])

    def native_account(owner, amount, initialized):
        if not initialized:
            return bytes(behavior.ACCOUNT_LEN)
        return behavior.encode_account({
            "initialized": True, "mint": native_key,
            "owner": owner, "amount": amount,
            "delegate": None, "state": 1,
            "is_native": rents["src"],
            "delegated_amount": 0,
            "close_authority": None})

    def modeled_state(model):
        return {
            "multisig": multisig_bytes(
                MULTISIG_M, members,
                initialized=model["multisig_initialized"]),
            "mint": behavior.encode_mint({
                "initialized": True,
                "decimals": behavior.DECIMALS,
                "supply": MULTISIG_NATIVE_OTHER_AMOUNT,
                "mint_authority": holder.pubkey,
                "freeze_authority": None}),
            "src": None if model["src_closed"] else
                native_account(
                    multisig, model["src_amount"],
                    model["src_initialized"]),
            "dst": native_account(
                holder.pubkey, model["dst_amount"],
                model["dst_initialized"]),
            "other": behavior.encode_account({
                "initialized": True, "mint": mint,
                "owner": holder.pubkey,
                "amount": MULTISIG_NATIVE_OTHER_AMOUNT,
                "delegate": None, "state": 1,
                "is_native": None, "delegated_amount": 0,
                "close_authority": None}),
            "holder": b"",
            "rent_destination":
                b"" if model["src_closed"] else None,
        }

    def modeled_lamports(model):
        return {
            "multisig": rents["multisig"],
            "mint": rents["mint"],
            "src": 0 if model["src_closed"] else
                rents["src"]
                + model["src_lamports_above_rent"],
            "dst": rents["dst"]
                + model["dst_lamports_above_rent"],
            "other": rents["other"],
            "holder": MULTISIG_NATIVE_HOLDER_LAMPORTS
                - model["holder_lamports_spent"],
            "rent_destination":
                rents["src"]
                + model["src_lamports_above_rent"]
                if model["src_closed"] else 0,
        }

    watched = {"multisig": multisig, "mint": mint,
               "src": src, "dst": dst, "other": other,
               "holder": holder.pubkey,
               "rent_destination": rent_destination.pubkey}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    addresses = {
        "multisig": multisig, "mint": mint, "src": src,
        "dst": dst, "other": other,
        "rent_destination": rent_destination.pubkey,
        "mallory": mallory.pubkey,
        "holder": holder.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    signer_kps = {**member_kps, "mallory": mallory,
                  "holder": holder}
    previous = snapshot()
    pre_model = {"multisig_initialized": False,
                 "src_initialized": False,
                 "dst_initialized": False,
                 "src_amount": 0, "dst_amount": 0,
                 "src_lamports_above_rent":
                     MULTISIG_NATIVE_SRC_AMOUNT,
                 "dst_lamports_above_rent":
                     MULTISIG_NATIVE_DST_AMOUNT_BEFORE,
                 "holder_lamports_spent": 0,
                 "src_closed": False}
    pre_state_match = all(
        previous[role]
        == (modeled_lamports(pre_model)[role],
            modeled_state(pre_model)[role])
        for role in watched)
    rows = []
    src_decoded_before_close = None
    for label, instruction, expect_ok, reason, signers, \
            model in multisig_native_cases(
                addresses, token_program_id):
        if label == "close-two-members-with-balance" \
                and previous["src"][1]:
            src_decoded_before_close = \
                behavior.decode_account(previous["src"][1])
            native_tag, native_reserve = \
                struct.unpack_from(
                    "<IQ", previous["src"][1], 109)
            src_decoded_before_close["is_native_tag"] = \
                native_tag
            src_decoded_before_close[
                "is_native_reserve"] = native_reserve
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        expected_lamports = modeled_lamports(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == expected_lamports[role]
                for role in watched),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
    final = previous
    final_model = rows[-1]["model"]
    leg = {
        "note": "pinned "
                + ("Token-2022" if is_2022 else "SPL Token")
                + " bytes preloaded at its canonical id, "
                "as in the token legs; a 2-of-3 multisig "
                "owns a native (wrapped SOL) source and "
                "the holder the native destination, each "
                "created holding rent plus a balance "
                "above it. "
                + ("The pinned Token-2022 bytes refuse "
                   "InitializeAccount3 against the native "
                   "mint with IncorrectProgramId, so the "
                   "source and destination never "
                   "initialize: the holder's lamport "
                   "top-ups land as bare lamports, and "
                   "SyncNative, plain Transfer, and "
                   "CloseAccount are refused "
                   "UninitializedAccount however many "
                   "members sign. "
                   if is_2022 else
                   "InitializeAccount3 sets is_native to "
                   "the rent reserve and the amount to "
                   "the lamports above it; the holder's "
                   "lamport top-up moves the amount only "
                   "once SyncNative, listing no signer "
                   "accounts, credits it; plain Transfer "
                   "under two distinct members moves "
                   "lamports with the amount; and "
                   "CloseAccount under two members "
                   "closes the source with its balance "
                   "still in it, the whole lamport "
                   "balance landing in the rent "
                   "destination. ")
                + "SyncNative on the non-native account "
                "is refused. The fee payer is a separate "
                "key and signs no case as a member. The "
                "native mint account is not preloaded "
                "locally; a close authority over a "
                "native account, TransferChecked of a "
                "native balance, and mints carrying "
                "extensions are not exercised; not an "
                "audit",
        "token_program_id": token_program_id,
        "native_mint": NATIVE_MINT_ID,
        "multisig_len": MULTISIG_LEN,
        "multisig_m": MULTISIG_M,
        "multisig_n": len(members),
        "members": [chain.b58encode(m) for m in members],
        "multisig_account": chain.b58encode(multisig),
        "mint": chain.b58encode(mint),
        "src": chain.b58encode(src),
        "dst": chain.b58encode(dst),
        "other": chain.b58encode(other),
        "src_owner": chain.b58encode(multisig),
        "dst_owner": chain.b58encode(holder.pubkey),
        "holder_account": chain.b58encode(holder.pubkey),
        "rent_destination":
            chain.b58encode(rent_destination.pubkey),
        "src_amount_before": MULTISIG_NATIVE_SRC_AMOUNT,
        "dst_amount_before":
            MULTISIG_NATIVE_DST_AMOUNT_BEFORE,
        "other_amount": MULTISIG_NATIVE_OTHER_AMOUNT,
        "src_topup": MULTISIG_NATIVE_SRC_TOPUP,
        "dst_topup": MULTISIG_NATIVE_DST_TOPUP,
        "transfer_amount": MULTISIG_NATIVE_TRANSFER_AMOUNT,
        "holder_lamports_before":
            MULTISIG_NATIVE_HOLDER_LAMPORTS,
        "holder_lamports_after": final["holder"][0],
        "src_rent_lamports": rents["src"],
        "src_initialized_after":
            final_model["src_initialized"],
        "dst_initialized_after":
            final_model["dst_initialized"],
        "src_amount_after": final_model["src_amount"],
        "dst_amount_after": final_model["dst_amount"],
        "src_lamports_above_rent_after":
            final_model["src_lamports_above_rent"],
        "dst_lamports_above_rent_after":
            final_model["dst_lamports_above_rent"],
        "src_closed": final["src"] == (0, None),
        "rent_destination_lamports_before": 0,
        "rent_destination_lamports_after":
            final["rent_destination"][0],
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "multisig_bytes_match":
            final["multisig"][1]
            == multisig_bytes(MULTISIG_M, members),
        "mint_bytes_match":
            final["mint"][1]
            == modeled_state(final_model)["mint"],
        "src_bytes_match":
            final["src"][1]
            == modeled_state(final_model)["src"],
        "dst_bytes_match":
            final["dst"][1]
            == modeled_state(final_model)["dst"],
        "other_bytes_match":
            final["other"][1]
            == modeled_state(final_model)["other"],
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "src_decoded_before_close":
            src_decoded_before_close,
        "dst_decoded": behavior.decode_account(final["dst"][1])
                       if final["dst"][1]
                       and final_model["dst_initialized"]
                       else None,
        "other_decoded":
            behavior.decode_account(final["other"][1])
            if final["other"][1] else None,
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["expect_ok"])
        and all(not r["unchanged"] for r in rows
                if r["expect_ok"])
        and leg["multisig_bytes_match"]
        and leg["mint_bytes_match"]
        and leg["src_bytes_match"]
        and leg["dst_bytes_match"]
        and leg["other_bytes_match"]
        and leg["src_closed"] == (not is_2022)
        and final_model["src_initialized"]
            == (not is_2022)
        and final_model["dst_initialized"]
            == (not is_2022))
    return leg

# --- multisig initialization shapes leg ---------------------------
# The initialization surface the earlier multisig legs
# did not sample, against each pinned token program in
# turn: the legacy rent-sysvar InitializeMultisig form
# (data [2, m], accounts multisig, rent sysvar, then
# members -- every earlier leg used InitializeMultisig2,
# data [19, m], no rent account), member counts at the
# edges (1-of-1, 3-of-3, 6-of-11 at the 11-slot cap,
# zero members and twelve members refused), a multisig
# account of the wrong length, one owned by the system
# program instead of the token program, and duplicate
# member slots. The duplicate shape is the finding:
# initialization accepts the same key in two of the
# three slots verbatim, and the threshold count then
# counts slots, not distinct keys -- at m=2 with slots
# [a, a, b] the single key a, listed once and signing
# once, moves funds alone, while b alone is refused;
# at m=3 with the same slots a alone is refused (two
# slots) and a plus b succeeds (three slots, two
# distinct keys). So a duplicated member is not a
# distinct-signer multisig at the stated threshold,
# pinned as observed in both pinned programs. The
# legacy form with a non-rent account in the rent slot
# is refused InvalidArgument; with the rent sysvar it
# initializes byte-identically to InitializeMultisig2
# and its source moves under two members, and
# re-initializing it through the legacy form is
# refused. Zero and twelve members are refused in
# both forms; the wrong-length (165-byte) account and
# the system-owned 355-byte account are refused too,
# so neither initializes -- the one place the two
# programs' error kinds diverge (SPL Token
# InvalidAccountData / ExternalAccountDataModified,
# Token-2022 InvalidArgument / IncorrectProgramId),
# pinned per program in the gate. Refusals leave every watched account's
# bytes and lamports unchanged; exact modeled bytes
# and lamports are compared after every case. An
# 11-of-11 transfer is not sampled: eleven member
# signatures plus the separate fee payer exceed the
# 1232-byte transaction limit, so the cap is sampled
# at 6-of-11; mints carrying extensions are not
# exercised.
RENT_SYSVAR_ID = "SysvarRent111111111111111111111111111111111"
MULTISIG_INIT_DST_AMOUNT_BEFORE = 7
MULTISIG_INIT_REFUSAL_AMOUNT = 10_001
MULTISIG_INIT_SRC_AMOUNTS = {
    "legacy": 1_000_000, "duplicate": 900_000,
    "duplicate3": 800_000, "single": 700_000,
    "full": 600_000, "max": 500_000}
MULTISIG_INIT_TRANSFER_AMOUNTS = {
    "legacy": 123_457, "duplicate": 111_111,
    "duplicate3": 222_222, "single": 33_333,
    "full": 44_444, "max": 55_555}
MULTISIG_INIT_MAX_M = 6
MULTISIG_INIT_WRONG_LENGTH = 165


def initialize_multisig_legacy_instruction(
        multisig, members, m, rent_account=None,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Legacy InitializeMultisig instruction tuple.
    Pure. Data is [2, m]; accounts are the multisig
    writable, the rent sysvar readonly, then the
    members readonly non-signers, unlike
    InitializeMultisig2's [19, m] with no rent
    account. rent_account overrides the rent slot,
    for the wrong-rent refusal."""
    rent = rent_account if rent_account is not None \
        else chain.b58decode(RENT_SYSVAR_ID)
    return (chain.b58decode(token_program_id),
            [(multisig, False, True), (rent, False, False)]
            + [(member, False, False) for member in members],
            bytes([2, m]))


def multisig_init_shapes_cases(
        addresses,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. addresses carries the mint,
    destination, holder, mallory, member_1..member_12,
    the nine multisig accounts (legacy, duplicate,
    duplicate3, single, full, max, rejected,
    wrong_length, system_owned -- the
    rejected one reused for the zero/twelve attempts
    since none initializes it), and a funded source
    per shape that initializes. Model is the exact
    state after the case: which shapes are
    initialized and each source and the destination
    amount. Both pinned programs agree on every
    outcome here, so unlike the native leg the
    expectations are not program-dependent; only the
    wrong-length and system-owned error kinds
    diverge, stated per program in the gate. Each refusal differs
    from a succeeding instruction in one respect --
    rent slot, signer set, slot count, member count,
    account length, or account owner -- so the
    refusal is attributable to that one difference.
    The cases expected to succeed against intuition
    are the duplicate-slot transfers: one distinct
    key satisfies m=2 when it occupies two slots, and
    two distinct keys satisfy m=3 the same way."""
    members = [addresses[f"member_{i}"] for i in range(1, 13)]
    a, b, c = members[0], members[1], members[2]
    mint, dst = addresses["mint"], addresses["dst"]
    mallory = addresses["mallory"]
    shapes = ("legacy", "duplicate", "duplicate3",
              "single", "full", "max")
    before = {f"{shape}_initialized": False
              for shape in shapes}
    before.update(
        {f"src_{shape}_amount":
         MULTISIG_INIT_SRC_AMOUNTS[shape]
         for shape in shapes})
    before["dst_amount"] = MULTISIG_INIT_DST_AMOUNT_BEFORE

    def after(model, shape, transferred=False):
        out = {**model, f"{shape}_initialized": True}
        if transferred:
            amount = MULTISIG_INIT_TRANSFER_AMOUNTS[shape]
            out[f"src_{shape}_amount"] -= amount
            out["dst_amount"] += amount
        return out

    legacy_live = after(before, "legacy")
    legacy_moved = after(legacy_live, "legacy", True)
    duplicate_live = after(legacy_moved, "duplicate")
    duplicate_moved = after(duplicate_live, "duplicate",
                            True)
    duplicate3_live = after(duplicate_moved, "duplicate3")
    duplicate3_moved = after(duplicate3_live, "duplicate3",
                             True)
    single_live = after(duplicate3_moved, "single")
    single_moved = after(single_live, "single", True)
    full_live = after(single_moved, "full")
    full_moved = after(full_live, "full", True)
    max_live = after(full_moved, "max")
    max_moved = after(max_live, "max", True)

    def transfer(shape, signer_accounts, amount=None):
        return multisig_transfer_instruction(
            addresses[f"src_{shape}"], mint, dst,
            addresses[f"ms_{shape}"], signer_accounts,
            MULTISIG_INIT_REFUSAL_AMOUNT
            if amount is None else amount,
            token_program_id)

    def moved(shape, signer_accounts):
        return transfer(
            shape, signer_accounts,
            MULTISIG_INIT_TRANSFER_AMOUNTS[shape])

    def init2(role, member_list, m):
        return initialize_multisig_instruction(
            addresses[role], member_list, m,
            token_program_id)

    def init_legacy(role, member_list, m, rent=None):
        return initialize_multisig_legacy_instruction(
            addresses[role], member_list, m, rent,
            token_program_id)

    member_roles = [f"member_{i}" for i in range(1, 13)]
    return [
        ("initialize-legacy-wrong-rent-account",
         init_legacy("ms_legacy", [a, b, c], MULTISIG_M,
                     rent=mallory),
         False, "the rent slot holds a non-rent account",
         (), before),
        ("initialize-legacy-rent-sysvar",
         init_legacy("ms_legacy", [a, b, c], MULTISIG_M),
         True, None, (), legacy_live),
        ("transfer-legacy-one-member",
         transfer("legacy", [(a, True)]),
         False, "one member is below the 2-of-3 threshold",
         ("member_1",), legacy_live),
        ("transfer-legacy-two-members",
         moved("legacy", [(a, True), (b, True)]),
         True, None, ("member_1", "member_2"),
         legacy_moved),
        ("reinitialize-legacy-form",
         init_legacy("ms_legacy", [a, b, c], MULTISIG_M),
         False, "multisig is already initialized",
         (), legacy_moved),
        ("initialize-duplicate-members",
         init2("ms_duplicate", [a, a, b], MULTISIG_M),
         True, None, (), duplicate_live),
        ("transfer-duplicate-single-slot-member-alone",
         transfer("duplicate", [(b, True)]),
         False, "the member occupying one slot is below "
                "the m=2 threshold alone",
         ("member_2",), duplicate_live),
        ("transfer-duplicate-two-slot-member-alone",
         moved("duplicate", [(a, True)]),
         True, None, ("member_1",), duplicate_moved),
        ("initialize-duplicate-members-m3",
         init2("ms_duplicate3", [a, a, b], 3),
         True, None, (), duplicate3_live),
        ("transfer-duplicate-m3-two-slot-member-alone",
         transfer("duplicate3", [(a, True)]),
         False, "two slots are below the m=3 threshold",
         ("member_1",), duplicate3_live),
        ("transfer-duplicate-m3-two-distinct-keys",
         moved("duplicate3", [(a, True), (b, True)]),
         True, None, ("member_1", "member_2"),
         duplicate3_moved),
        ("initialize-single-member",
         init2("ms_single", [a], 1),
         True, None, (), single_live),
        ("transfer-single-nonmember",
         transfer("single", [(mallory, True)]),
         False, "a nonmember signature does not count "
                "toward the 1-of-1 threshold",
         ("mallory",), single_live),
        ("transfer-single-member",
         moved("single", [(a, True)]),
         True, None, ("member_1",), single_moved),
        ("initialize-full-threshold",
         init2("ms_full", [a, b, c], 3),
         True, None, (), full_live),
        ("transfer-full-two-members",
         transfer("full", [(a, True), (b, True)]),
         False, "two members are below the 3-of-3 "
                "threshold",
         ("member_1", "member_2"), full_live),
        ("transfer-full-three-members",
         moved("full", [(a, True), (b, True), (c, True)]),
         True, None, ("member_1", "member_2", "member_3"),
         full_moved),
        ("initialize-zero-members",
         init2("ms_rejected", [], 1),
         False, "zero members is refused",
         (), full_moved),
        ("initialize-twelve-members",
         init2("ms_rejected", members, MULTISIG_M),
         False, "twelve members exceed the 11-slot cap",
         (), full_moved),
        ("initialize-twelve-members-legacy",
         init_legacy("ms_rejected", members, MULTISIG_M),
         False, "twelve members exceed the 11-slot cap "
                "in the legacy form too",
         (), full_moved),
        ("initialize-wrong-length-account",
         init2("ms_wrong_length", [a, b, c], MULTISIG_M),
         False, "a 165-byte account is not the 355-byte "
                "multisig length",
         (), full_moved),
        ("initialize-system-owned-account",
         init2("ms_system_owned", [a, b, c], MULTISIG_M),
         False, "the account is owned by the system "
                "program, not the token program",
         (), full_moved),
        ("initialize-max-members",
         init2("ms_max", members[:11],
               MULTISIG_INIT_MAX_M),
         True, None, (), max_live),
        ("transfer-max-five-members",
         transfer("max", [(m, True)
                          for m in members[:5]]),
         False, "five members are below the 6-of-11 "
                "threshold",
         tuple(member_roles[:5]), max_live),
        ("transfer-max-six-members",
         moved("max", [(m, True) for m in members[5:11]]),
         True, None, tuple(member_roles[5:11]), max_moved),
    ]


def _multisig_init_shapes_leg(
        url, payer,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Multisig initialization shapes on the validator.

    Setup creates an extension-free mint (holder as
    mint authority), a holder-owned destination, nine
    multisig accounts left uninitialized for the
    cases (six shapes that initialize, one reused for
    the zero/twelve-member refusals, one 165-byte
    wrong-length account, and one 355-byte account
    owned by the system program), and a funded source
    owned by each initializing shape. The
    multisig_init_shapes_cases sequence then runs as
    signed transactions with the validator payer as
    fee payer only; bytes and lamports of the mint,
    destination, every multisig account, and every
    source are read back after every case and compared
    to the exact modeled state, refusals included.
    Run for both pinned token programs; the modeled
    outcomes agree, duplicate-slot counting included,
    with only the wrong-length and system-owned error
    kinds diverging between the programs.
    An 11-of-11 transfer (eleven member signatures
    plus the separate fee payer exceed the 1232-byte
    transaction limit) and mints carrying extensions
    are not exercised here."""
    token_key = chain.b58decode(token_program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    suffix = "-2022" if is_2022 else ""

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-init-shapes{suffix}-{name}"
            .encode()).digest())

    member_kps = {f"member_{i}": throwaway(f"member-{i}")
                  for i in range(1, 13)}
    mallory = throwaway("mallory")
    holder = throwaway("holder")
    shapes = ("legacy", "duplicate", "duplicate3",
              "single", "full", "max")
    account_kps = {
        role: throwaway(role.replace("_", "-"))
        for role in ("mint", "dst",
                     *(f"ms_{shape}" for shape in shapes),
                     "ms_rejected", "ms_wrong_length",
                     "ms_system_owned",
                     *(f"src_{shape}" for shape in shapes))}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"mint": behavior.MINT_LEN,
              "dst": behavior.ACCOUNT_LEN,
              "ms_wrong_length":
                  MULTISIG_INIT_WRONG_LENGTH}
    for shape in shapes:
        spaces[f"ms_{shape}"] = MULTISIG_LEN
        spaces[f"src_{shape}"] = behavior.ACCOUNT_LEN
    spaces["ms_rejected"] = MULTISIG_LEN
    spaces["ms_system_owned"] = MULTISIG_LEN
    rents = {}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        rents[role] = rent
        owner = system_key if role == "ms_system_owned" \
            else token_key
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, spaces[role])
            + owner)])
    mint = account_kps["mint"].pubkey
    dst = account_kps["dst"].pubkey
    members = [member_kps[f"member_{i}"].pubkey
               for i in range(1, 13)]
    send_step("initialize-mint", [payer], [(
        token_key, [(mint, False, True)],
        bytes([20, behavior.DECIMALS]) + holder.pubkey
        + b"\x00")])
    send_step("initialize-dst", [payer], [(
        token_key, [(dst, False, True), (mint, False, False)],
        bytes([18]) + holder.pubkey)])
    send_step("mint-dst-amount", [payer, holder], [
        multisig_mint_instruction(
            mint, dst, holder.pubkey, [],
            MULTISIG_INIT_DST_AMOUNT_BEFORE,
            token_program_id, authority_signer=True)])
    for shape in shapes:
        src = account_kps[f"src_{shape}"].pubkey
        send_step(f"initialize-src-{shape}", [payer], [(
            token_key,
            [(src, False, True), (mint, False, False)],
            bytes([18])
            + account_kps[f"ms_{shape}"].pubkey)])
        send_step(f"mint-src-{shape}", [payer, holder], [
            multisig_mint_instruction(
                mint, src, holder.pubkey, [],
                MULTISIG_INIT_SRC_AMOUNTS[shape],
                token_program_id, authority_signer=True)])

    shape_members = {
        "legacy": members[:3],
        "duplicate": [members[0], members[0], members[1]],
        "duplicate3": [members[0], members[0], members[1]],
        "single": members[:1],
        "full": members[:3],
        "max": members[:11],
    }
    shape_m = {"legacy": MULTISIG_M, "duplicate": MULTISIG_M,
               "duplicate3": 3, "single": 1, "full": 3,
               "max": MULTISIG_INIT_MAX_M}
    supply = (sum(MULTISIG_INIT_SRC_AMOUNTS.values())
              + MULTISIG_INIT_DST_AMOUNT_BEFORE)

    def modeled_account(owner, amount):
        return behavior.encode_account({
            "initialized": True, "mint": mint,
            "owner": owner, "amount": amount,
            "delegate": None, "state": 1, "is_native": None,
            "delegated_amount": 0, "close_authority": None})

    def modeled_state(model):
        state = {
            "mint": behavior.encode_mint({
                "initialized": True,
                "decimals": behavior.DECIMALS,
                "supply": supply,
                "mint_authority": holder.pubkey,
                "freeze_authority": None}),
            "dst": modeled_account(holder.pubkey,
                                   model["dst_amount"]),
            "ms_rejected": bytes(MULTISIG_LEN),
            "ms_wrong_length":
                bytes(MULTISIG_INIT_WRONG_LENGTH),
            "ms_system_owned": bytes(MULTISIG_LEN),
        }
        for shape in shapes:
            state[f"ms_{shape}"] = multisig_bytes(
                shape_m[shape], shape_members[shape],
                initialized=model[f"{shape}_initialized"])
            state[f"src_{shape}"] = modeled_account(
                account_kps[f"ms_{shape}"].pubkey,
                model[f"src_{shape}_amount"])
        return state

    watched = {role: kp.pubkey
               for role, kp in account_kps.items()}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    addresses = {
        **watched, "mallory": mallory.pubkey,
        "holder": holder.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    signer_kps = {**member_kps, "mallory": mallory}
    previous = snapshot()
    pre_model = {f"{shape}_initialized": False
                 for shape in shapes}
    pre_model.update(
        {f"src_{shape}_amount":
         MULTISIG_INIT_SRC_AMOUNTS[shape]
         for shape in shapes})
    pre_model["dst_amount"] = MULTISIG_INIT_DST_AMOUNT_BEFORE
    pre_state_match = all(
        previous[role]
        == (rents[role], modeled_state(pre_model)[role])
        for role in watched)
    rows = []
    for label, instruction, expect_ok, reason, signers, \
            model in multisig_init_shapes_cases(
                addresses, token_program_id):
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == rents[role]
                for role in watched),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
    final = previous
    final_model = rows[-1]["model"]

    def decoded_shape(role):
        data = final[role][1]
        if not data or len(data) != MULTISIG_LEN:
            return None
        return multisig_decode(data)

    leg = {
        "note": "pinned "
                + ("Token-2022" if is_2022 else "SPL Token")
                + " bytes preloaded at its canonical id, "
                "as in the token legs; multisig "
                "initialization shapes the earlier legs "
                "did not sample. The legacy rent-sysvar "
                "InitializeMultisig form initializes "
                "byte-identically to InitializeMultisig2 "
                "and refuses a non-rent account in the "
                "rent slot; 1-of-1, 3-of-3, and 6-of-11 "
                "at the 11-slot cap initialize and move "
                "only at threshold; zero and twelve "
                "members are refused in both forms, as "
                "are a 165-byte wrong-length account and "
                "a system-owned 355-byte account. "
                "Duplicate member slots initialize "
                "verbatim and the threshold counts "
                "slots, not distinct keys: at m=2 with "
                "slots [a, a, b] the key a alone moves "
                "funds while b alone is refused, and "
                "at m=3 a alone is refused while a "
                "plus b succeeds. The fee payer is a "
                "separate key and signs no case as a "
                "member. An 11-of-11 transfer and mints "
                "carrying extensions are not exercised; "
                "not an audit",
        "token_program_id": token_program_id,
        "rent_sysvar": RENT_SYSVAR_ID,
        "multisig_len": MULTISIG_LEN,
        "max_signers": MULTISIG_MAX_SIGNERS,
        "members": [chain.b58encode(m) for m in members],
        "mint": chain.b58encode(mint),
        "dst": chain.b58encode(dst),
        "dst_owner": chain.b58encode(holder.pubkey),
        "multisig_accounts": {
            shape: chain.b58encode(
                account_kps[f"ms_{shape}"].pubkey)
            for shape in shapes},
        "rejected_account": chain.b58encode(
            account_kps["ms_rejected"].pubkey),
        "wrong_length_account": chain.b58encode(
            account_kps["ms_wrong_length"].pubkey),
        "wrong_length": MULTISIG_INIT_WRONG_LENGTH,
        "system_owned_account": chain.b58encode(
            account_kps["ms_system_owned"].pubkey),
        "src_amounts_before": dict(
            MULTISIG_INIT_SRC_AMOUNTS),
        "transfer_amounts": dict(
            MULTISIG_INIT_TRANSFER_AMOUNTS),
        "dst_amount_before":
            MULTISIG_INIT_DST_AMOUNT_BEFORE,
        "src_amounts_after": {
            shape: final_model[f"src_{shape}_amount"]
            for shape in shapes},
        "dst_amount_after": final_model["dst_amount"],
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "bytes_match": {
            role: final[role][1]
            == modeled_state(final_model)[role]
            for role in watched},
        "shapes_decoded": {
            shape: decoded_shape(f"ms_{shape}")
            for shape in shapes},
        "rejected_decoded": decoded_shape("ms_rejected"),
        "system_owned_decoded":
            decoded_shape("ms_system_owned"),
        "dst_decoded": behavior.decode_account(final["dst"][1])
                       if final["dst"][1] else None,
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["expect_ok"])
        and all(not r["unchanged"] for r in rows
                if r["expect_ok"])
        and all(leg["bytes_match"].values()))
    return leg

# --- multisig account-initialization forms leg ---------------------
# The token-account initialization surface the earlier
# multisig legs did not sample, against each pinned
# token program in turn: every earlier leg created its
# multisig-owned source in setup through
# InitializeAccount3 (data [18] plus the owner, no rent
# account), so the two rent-sysvar forms were never
# exercised naming a multisig owner --
# InitializeAccount (data [1], accounts account, mint,
# owner, rent sysvar) and InitializeAccount2 (data
# [16] plus the owner, accounts account, mint, rent
# sysvar). All three forms initialize byte-identically
# under a 2-of-3 multisig owner, neither rent-sysvar
# form accepts a non-rent account in the rent slot,
# and no member signs any initialization: the fee
# payer alone creates an account owned by a multisig
# whose members never consented to that account, which
# then moves only at threshold like any other
# multisig-owned source. The owner need not even be
# an initialized multisig yet: an account naming a
# still-uninitialized multisig account initializes and
# accepts minted funds, transfers out are refused
# UninitializedAccount while the multisig is
# uninitialized, and the same transfer succeeds once
# the multisig initializes -- funds can sit in an
# account whose authority does not exist yet, pinned
# as observed in both programs. InitializeImmutableOwner
# (data [22], the account alone) is where the programs
# diverge, pinned per program like the native leg:
# the pinned Token-2022 bytes refuse it on a plain
# 165-byte account (InvalidAccountData -- no room for
# the extension) and accept it on a 170-byte account
# before initialization, writing the ImmutableOwner
# TLV tail (account-type byte, then type 7, length 0),
# after which InitializeAccount3 under the multisig,
# minting, and a two-member transfer all succeed but
# a two-member SetAuthority owner rotation is refused
# Custom -- the owner is locked even against the
# multisig threshold. The pinned SPL Token bytes
# accept the same instruction on a 165-byte
# uninitialized account and write nothing: the account
# initializes byte-identically to a plain account, its
# owner rotates away under two members, and the new
# single owner moves the funds -- an immutable-owner
# request the SPL bytes silently do not honor, stated
# as observed, not as a claim about other versions.
# On a 170-byte account the SPL bytes refuse
# InitializeImmutableOwner, InitializeAccount3,
# MintTo, and TransferChecked alike
# (InvalidAccountData), so that account never
# initializes. Both programs refuse
# InitializeImmutableOwner after initialization,
# initialization against an uninitialized mint, an
# 82-byte wrong-length account, and a system-owned
# 165-byte account (the system-owned error kind
# diverges, as in the initialization shapes leg), and
# both accept an account created holding lamports
# above rent, the excess staying as lamports with the
# token amount zero. Refusals -- and the SPL
# immutable-owner no-op -- leave every watched
# account's bytes and lamports unchanged; exact
# modeled bytes and lamports are compared after every
# case. An account created below rent exemption is
# not sampled (the runtime refuses the create/allocate
# itself on this backend, before the token program
# runs), and mints carrying extensions are not
# exercised.
MULTISIG_ACCOUNT_INIT_DST_AMOUNT_BEFORE = 7
MULTISIG_ACCOUNT_INIT_REFUSAL_AMOUNT = 10_001
MULTISIG_ACCOUNT_INIT_MINT_AMOUNTS = {
    "legacy": 1_000_000, "account2": 900_000,
    "account3": 800_000, "immutable165": 700_000,
    "immutable170": 600_000, "late": 500_000}
MULTISIG_ACCOUNT_INIT_TRANSFER_AMOUNTS = {
    "legacy": 123_457, "account2": 111_111,
    "account3": 99_999, "immutable165": 88_888,
    "immutable170": 77_777, "late": 66_666}
MULTISIG_ACCOUNT_INIT_IMMUTABLE_LEN = 170
MULTISIG_ACCOUNT_INIT_WRONG_LENGTH = 82
MULTISIG_ACCOUNT_INIT_EXCESS_LAMPORTS = 12_345


def initialize_account_legacy_instruction(
        account, mint, owner, rent_account=None,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Legacy InitializeAccount instruction tuple. Pure.
    Data is [1]; accounts are the account writable,
    then mint, owner, and the rent sysvar readonly
    non-signers -- the owner is an account reference
    here, not instruction data, and need not sign.
    rent_account overrides the rent slot, for the
    wrong-rent refusal."""
    rent = rent_account if rent_account is not None \
        else chain.b58decode(RENT_SYSVAR_ID)
    return (chain.b58decode(token_program_id),
            [(account, False, True), (mint, False, False),
             (owner, False, False), (rent, False, False)],
            bytes([1]))


def initialize_account2_instruction(
        account, mint, owner, rent_account=None,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """InitializeAccount2 instruction tuple. Pure. Data
    is [16] plus the owner pubkey; accounts are the
    account writable, then mint and the rent sysvar
    readonly. rent_account overrides the rent slot,
    for the wrong-rent refusal."""
    rent = rent_account if rent_account is not None \
        else chain.b58decode(RENT_SYSVAR_ID)
    return (chain.b58decode(token_program_id),
            [(account, False, True), (mint, False, False),
             (rent, False, False)],
            bytes([16]) + owner)


def initialize_account3_instruction(
        account, mint, owner,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """InitializeAccount3 instruction tuple. Pure. Data
    is [18] plus the owner pubkey; accounts are the
    account writable and the mint readonly, with no
    rent account -- the form every earlier leg's setup
    used, sampled here as a case in its own right."""
    return (chain.b58decode(token_program_id),
            [(account, False, True), (mint, False, False)],
            bytes([18]) + owner)


def initialize_immutable_owner_instruction(
        account,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """InitializeImmutableOwner instruction tuple. Pure.
    Data is [22]; the account alone, writable. Whether
    the pinned bytes record anything is the leg's
    question, not this builder's."""
    return (chain.b58decode(token_program_id),
            [(account, False, True)],
            bytes([22]))


def multisig_account_init_cases(
        addresses,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. addresses carries the mint, an
    uninitialized mint, the destination, holder,
    mallory, member_a..member_c, the initialized 2-of-3
    multisig, a second multisig account left
    uninitialized for the late segment, one source per
    shape (legacy, account2, account3, immutable165,
    immutable170, late, excess), and the rejected
    accounts (uninitialized-mint target, wrong-length,
    system-owned). Model is the exact state after the
    case: supply, destination amount, which shapes are
    initialized and their amounts, whether the
    immutable165 owner has rotated to the holder,
    whether the immutable170 tail is written, and
    whether the late multisig is initialized. The two
    pinned programs diverge at InitializeImmutableOwner,
    so expect_ok and the model are program-dependent
    in that segment: under SPL Token the 165-byte
    request succeeds as a no-op and the 170-byte
    account never initializes, while under Token-2022
    the 165-byte request is refused and the 170-byte
    account initializes with the extension tail and a
    locked owner. Each refusal differs from a
    succeeding instruction in one respect -- rent slot,
    repetition, signer set, account length, account
    owner, mint state, or initialization order -- so
    the refusal is attributable to that one
    difference."""
    members = [addresses[role] for role in
               ("member_a", "member_b", "member_c")]
    a, b, c = members
    mint, dst = addresses["mint"], addresses["dst"]
    holder, mallory = addresses["holder"], addresses["mallory"]
    multisig = addresses["multisig"]
    multisig_late = addresses["multisig_late"]
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    shapes = ("legacy", "account2", "account3",
              "immutable165", "immutable170", "late",
              "excess")
    before = {f"{shape}_initialized": False
              for shape in shapes}
    before.update({f"src_{shape}_amount": 0
                   for shape in shapes})
    before.update({
        "immutable165_owner_is_holder": False,
        "immutable170_extension": False,
        "multisig_late_initialized": False,
        "dst_amount":
            MULTISIG_ACCOUNT_INIT_DST_AMOUNT_BEFORE,
        "supply": MULTISIG_ACCOUNT_INIT_DST_AMOUNT_BEFORE})

    def step(model, **changes):
        return {**model, **changes}

    def minted(model, shape):
        amount = MULTISIG_ACCOUNT_INIT_MINT_AMOUNTS[shape]
        return step(
            model,
            **{f"src_{shape}_amount":
               model[f"src_{shape}_amount"] + amount},
            supply=model["supply"] + amount)

    def moved(model, shape):
        amount = \
            MULTISIG_ACCOUNT_INIT_TRANSFER_AMOUNTS[shape]
        return step(
            model,
            **{f"src_{shape}_amount":
               model[f"src_{shape}_amount"] - amount},
            dst_amount=model["dst_amount"] + amount)

    legacy_live = step(before, legacy_initialized=True)
    account2_live = step(legacy_live,
                         account2_initialized=True)
    account3_live = step(account2_live,
                         account3_initialized=True)
    legacy_funded = minted(account3_live, "legacy")
    account2_funded = minted(legacy_funded, "account2")
    account3_funded = minted(account2_funded, "account3")
    legacy_moved = moved(account3_funded, "legacy")
    account2_moved = moved(legacy_moved, "account2")
    account3_moved = moved(account2_moved, "account3")
    # InitializeImmutableOwner on the 165-byte account
    # changes no modeled state under either program:
    # refused under Token-2022, a byte-for-byte no-op
    # under SPL Token.
    imm165_live = step(account3_moved,
                       immutable165_initialized=True)
    imm165_funded = minted(imm165_live, "immutable165")
    imm165_rotated = step(
        imm165_funded, immutable165_owner_is_holder=True)
    imm165_moved = moved(imm165_rotated, "immutable165")
    if is_2022:
        imm170_extended = step(
            imm165_moved, immutable170_extension=True)
        imm170_live = step(imm170_extended,
                           immutable170_initialized=True)
        imm170_funded = minted(imm170_live, "immutable170")
        imm170_moved = moved(imm170_funded, "immutable170")
    else:
        # The 170-byte account never initializes under
        # the SPL bytes; the whole segment is refused
        # with the model unchanged.
        imm170_extended = imm170_live = imm170_funded \
            = imm170_moved = imm165_moved
    late_live = step(imm170_moved, late_initialized=True)
    late_funded = minted(late_live, "late")
    late_ms_live = step(late_funded,
                        multisig_late_initialized=True)
    late_moved = moved(late_ms_live, "late")
    excess_live = step(late_moved, excess_initialized=True)

    def src(shape):
        return addresses[f"src_{shape}"]

    def mint_to(shape):
        return multisig_mint_instruction(
            mint, src(shape), holder, [],
            MULTISIG_ACCOUNT_INIT_MINT_AMOUNTS[shape],
            token_program_id, authority_signer=True)

    def transfer(shape, signer_accounts, amount=None,
                 authority=None):
        return multisig_transfer_instruction(
            src(shape), mint, dst,
            multisig if authority is None else authority,
            signer_accounts,
            MULTISIG_ACCOUNT_INIT_REFUSAL_AMOUNT
            if amount is None else amount,
            token_program_id)

    def moved_ix(shape, signer_accounts):
        return transfer(
            shape, signer_accounts,
            MULTISIG_ACCOUNT_INIT_TRANSFER_AMOUNTS[shape])

    def set_owner(shape, new_authority):
        return multisig_set_authority_instruction(
            src(shape), multisig, [(a, True), (b, True)],
            2, new_authority, token_program_id)

    imm170_uninitialized = (
        "the 170-byte account never initialized: the "
        "pinned SPL Token bytes refuse that length")
    return [
        ("initialize-account-legacy-wrong-rent",
         initialize_account_legacy_instruction(
             src("legacy"), mint, multisig,
             rent_account=mallory,
             token_program_id=token_program_id),
         False, "the rent slot holds a non-rent account",
         (), before),
        ("initialize-account-legacy",
         initialize_account_legacy_instruction(
             src("legacy"), mint, multisig,
             token_program_id=token_program_id),
         True, None, (), legacy_live),
        ("reinitialize-account-legacy",
         initialize_account_legacy_instruction(
             src("legacy"), mint, multisig,
             token_program_id=token_program_id),
         False, "account is already initialized",
         (), legacy_live),
        ("initialize-account2-wrong-rent",
         initialize_account2_instruction(
             src("account2"), mint, multisig,
             rent_account=mallory,
             token_program_id=token_program_id),
         False, "the rent slot holds a non-rent account",
         (), legacy_live),
        ("initialize-account2",
         initialize_account2_instruction(
             src("account2"), mint, multisig,
             token_program_id=token_program_id),
         True, None, (), account2_live),
        ("initialize-account3",
         initialize_account3_instruction(
             src("account3"), mint, multisig,
             token_program_id),
         True, None, (), account3_live),
        ("mint-to-legacy", mint_to("legacy"),
         True, None, ("holder",), legacy_funded),
        ("mint-to-account2", mint_to("account2"),
         True, None, ("holder",), account2_funded),
        ("mint-to-account3", mint_to("account3"),
         True, None, ("holder",), account3_funded),
        ("transfer-legacy-one-member",
         transfer("legacy", [(a, True)]),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), account3_funded),
        ("transfer-legacy-two-members",
         moved_ix("legacy", [(a, True), (b, True)]),
         True, None, ("member_a", "member_b"),
         legacy_moved),
        ("transfer-account2-two-members",
         moved_ix("account2", [(b, True), (c, True)]),
         True, None, ("member_b", "member_c"),
         account2_moved),
        ("transfer-account3-two-members",
         moved_ix("account3", [(a, True), (c, True)]),
         True, None, ("member_a", "member_c"),
         account3_moved),
        ("initialize-immutable-owner-165",
         initialize_immutable_owner_instruction(
             src("immutable165"), token_program_id),
         not is_2022,
         "a 165-byte account has no room for the "
         "ImmutableOwner extension" if is_2022 else None,
         (), account3_moved),
        ("initialize-account3-immutable-165",
         initialize_account3_instruction(
             src("immutable165"), mint, multisig,
             token_program_id),
         True, None, (), imm165_live),
        ("mint-to-immutable-165", mint_to("immutable165"),
         True, None, ("holder",), imm165_funded),
        ("set-owner-immutable-165-two-members",
         set_owner("immutable165", holder),
         True, None, ("member_a", "member_b"),
         imm165_rotated),
        ("transfer-immutable-165-new-owner",
         (chain.b58decode(token_program_id),
          [(src("immutable165"), False, True),
           (mint, False, False), (dst, False, True),
           (holder, True, False)],
          bytes([12])
          + struct.pack(
              "<Q",
              MULTISIG_ACCOUNT_INIT_TRANSFER_AMOUNTS[
                  "immutable165"])
          + bytes([behavior.DECIMALS])),
         True, None, ("holder",), imm165_moved),
        ("initialize-immutable-owner-170",
         initialize_immutable_owner_instruction(
             src("immutable170"), token_program_id),
         is_2022,
         "the pinned SPL Token bytes refuse a 170-byte "
         "account" if not is_2022 else None,
         (), imm170_extended),
        ("initialize-account3-immutable-170",
         initialize_account3_instruction(
             src("immutable170"), mint, multisig,
             token_program_id),
         is_2022,
         imm170_uninitialized if not is_2022 else None,
         (), imm170_live),
        ("mint-to-immutable-170", mint_to("immutable170"),
         is_2022,
         imm170_uninitialized if not is_2022 else None,
         ("holder",), imm170_funded),
        ("set-owner-immutable-170-two-members",
         set_owner("immutable170", holder),
         False,
         "the ImmutableOwner extension locks the owner "
         "against even two members" if is_2022
         else imm170_uninitialized,
         ("member_a", "member_b"), imm170_funded),
        ("transfer-immutable-170-two-members",
         moved_ix("immutable170", [(a, True), (b, True)]),
         is_2022,
         imm170_uninitialized if not is_2022 else None,
         ("member_a", "member_b"), imm170_moved),
        ("initialize-account-owner-uninitialized-multisig",
         initialize_account3_instruction(
             src("late"), mint, multisig_late,
             token_program_id),
         True, None, (), late_live),
        ("mint-to-late", mint_to("late"),
         True, None, ("holder",), late_funded),
        ("transfer-late-before-multisig-init",
         transfer("late", [(a, True), (b, True)],
                  authority=multisig_late),
         False, "the owner multisig account is still "
                "uninitialized",
         ("member_a", "member_b"), late_funded),
        ("initialize-multisig-late",
         initialize_multisig_instruction(
             multisig_late, members, MULTISIG_M,
             token_program_id),
         True, None, (), late_ms_live),
        ("transfer-late-two-members",
         transfer(
             "late", [(a, True), (b, True)],
             MULTISIG_ACCOUNT_INIT_TRANSFER_AMOUNTS[
                 "late"],
             authority=multisig_late),
         True, None, ("member_a", "member_b"),
         late_moved),
        ("initialize-account-uninitialized-mint",
         initialize_account3_instruction(
             addresses["src_rejected"],
             addresses["mint_uninitialized"], multisig,
             token_program_id),
         False, "the mint account is uninitialized",
         (), late_moved),
        ("initialize-account-wrong-length",
         initialize_account3_instruction(
             addresses["src_wrong_length"], mint,
             multisig, token_program_id),
         False, "an 82-byte account is not the 165-byte "
                "token account length",
         (), late_moved),
        ("initialize-account-system-owned",
         initialize_account3_instruction(
             addresses["src_system_owned"], mint,
             multisig, token_program_id),
         False, "the account is owned by the system "
                "program, not the token program",
         (), late_moved),
        ("initialize-account-excess-lamports",
         initialize_account3_instruction(
             src("excess"), mint, multisig,
             token_program_id),
         True, None, (), excess_live),
        ("initialize-immutable-owner-after-init",
         initialize_immutable_owner_instruction(
             src("account3"), token_program_id),
         False, "the account is already initialized",
         (), excess_live),
    ]


def _multisig_account_init_leg(
        url, payer,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Multisig account-initialization forms on the
    validator.

    Setup creates an extension-free mint (holder as
    mint authority), an uninitialized mint, a
    holder-owned destination, an initialized 2-of-3
    multisig, a second multisig account left
    uninitialized, one uninitialized source per shape
    (the immutable170 source 170 bytes, the excess
    source holding lamports above rent), and the
    rejected accounts (165-byte uninitialized-mint
    target, 82-byte wrong-length, 165-byte
    system-owned). The multisig_account_init_cases
    sequence then runs as signed transactions with the
    validator payer as fee payer only; bytes and
    lamports of every watched account are read back
    after every case and compared to the exact modeled
    state, refusals and the SPL immutable-owner no-op
    included. Run for both pinned token programs; the
    forms agree, InitializeImmutableOwner diverges as
    modeled per program. An account created below rent
    exemption and mints carrying extensions are not
    exercised here."""
    token_key = chain.b58decode(token_program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    suffix = "-2022" if is_2022 else ""

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-account-init{suffix}-{name}"
            .encode()).digest())

    member_kps = {role: throwaway(role.replace("_", "-"))
                  for role in ("member_a", "member_b",
                               "member_c")}
    mallory = throwaway("mallory")
    holder = throwaway("holder")
    shapes = ("legacy", "account2", "account3",
              "immutable165", "immutable170", "late",
              "excess")
    account_kps = {
        role: throwaway(role.replace("_", "-"))
        for role in ("mint", "mint_uninitialized", "dst",
                     "multisig", "multisig_late",
                     *(f"src_{shape}" for shape in shapes),
                     "src_rejected", "src_wrong_length",
                     "src_system_owned")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"mint": behavior.MINT_LEN,
              "mint_uninitialized": behavior.MINT_LEN,
              "dst": behavior.ACCOUNT_LEN,
              "multisig": MULTISIG_LEN,
              "multisig_late": MULTISIG_LEN,
              "src_immutable170":
                  MULTISIG_ACCOUNT_INIT_IMMUTABLE_LEN,
              "src_wrong_length":
                  MULTISIG_ACCOUNT_INIT_WRONG_LENGTH}
    for shape in shapes:
        spaces.setdefault(f"src_{shape}",
                          behavior.ACCOUNT_LEN)
    spaces["src_rejected"] = behavior.ACCOUNT_LEN
    spaces["src_system_owned"] = behavior.ACCOUNT_LEN
    rents = {}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        lamports = rent + (
            MULTISIG_ACCOUNT_INIT_EXCESS_LAMPORTS
            if role == "src_excess" else 0)
        rents[role] = lamports
        owner = system_key if role == "src_system_owned" \
            else token_key
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, lamports, spaces[role])
            + owner)])
    mint = account_kps["mint"].pubkey
    dst = account_kps["dst"].pubkey
    multisig = account_kps["multisig"].pubkey
    multisig_late = account_kps["multisig_late"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    send_step("initialize-mint", [payer], [(
        token_key, [(mint, False, True)],
        bytes([20, behavior.DECIMALS]) + holder.pubkey
        + b"\x00")])
    send_step("initialize-dst", [payer], [(
        token_key, [(dst, False, True), (mint, False, False)],
        bytes([18]) + holder.pubkey)])
    send_step("mint-dst-amount", [payer, holder], [
        multisig_mint_instruction(
            mint, dst, holder.pubkey, [],
            MULTISIG_ACCOUNT_INIT_DST_AMOUNT_BEFORE,
            token_program_id, authority_signer=True)])
    send_step("initialize-multisig", [payer], [
        initialize_multisig_instruction(
            multisig, members, MULTISIG_M,
            token_program_id)])

    def modeled_account(owner, amount, initialized):
        if not initialized:
            return bytes(behavior.ACCOUNT_LEN)
        return behavior.encode_account({
            "initialized": True, "mint": mint,
            "owner": owner, "amount": amount,
            "delegate": None, "state": 1, "is_native": None,
            "delegated_amount": 0, "close_authority": None})

    def modeled_state(model):
        state = {
            "mint": behavior.encode_mint({
                "initialized": True,
                "decimals": behavior.DECIMALS,
                "supply": model["supply"],
                "mint_authority": holder.pubkey,
                "freeze_authority": None}),
            "mint_uninitialized": bytes(behavior.MINT_LEN),
            "dst": modeled_account(
                holder.pubkey, model["dst_amount"], True),
            "multisig": multisig_bytes(MULTISIG_M, members),
            "multisig_late": multisig_bytes(
                MULTISIG_M, members,
                initialized=model[
                    "multisig_late_initialized"]),
            "src_rejected": bytes(behavior.ACCOUNT_LEN),
            "src_wrong_length": bytes(
                MULTISIG_ACCOUNT_INIT_WRONG_LENGTH),
            "src_system_owned": bytes(behavior.ACCOUNT_LEN),
        }
        for shape in shapes:
            owner = multisig_late if shape == "late" \
                else multisig
            if shape == "immutable165" and model[
                    "immutable165_owner_is_holder"]:
                owner = holder.pubkey
            data = modeled_account(
                owner, model[f"src_{shape}_amount"],
                model[f"{shape}_initialized"])
            if shape == "immutable170":
                if model["immutable170_extension"]:
                    tail = bytes([
                        2 if model["immutable170_initialized"]
                        else 0]) + struct.pack("<HH", 7, 0)
                    data = data + tail
                else:
                    data = bytes(
                        MULTISIG_ACCOUNT_INIT_IMMUTABLE_LEN)
            state[f"src_{shape}"] = data
        return state

    watched = {role: kp.pubkey
               for role, kp in account_kps.items()}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    addresses = {
        **watched, "mallory": mallory.pubkey,
        "holder": holder.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    signer_kps = {**member_kps, "mallory": mallory,
                  "holder": holder}
    previous = snapshot()
    pre_model = {f"{shape}_initialized": False
                 for shape in shapes}
    pre_model.update({f"src_{shape}_amount": 0
                      for shape in shapes})
    pre_model.update({
        "immutable165_owner_is_holder": False,
        "immutable170_extension": False,
        "multisig_late_initialized": False,
        "dst_amount":
            MULTISIG_ACCOUNT_INIT_DST_AMOUNT_BEFORE,
        "supply": MULTISIG_ACCOUNT_INIT_DST_AMOUNT_BEFORE})
    pre_state_match = all(
        previous[role]
        == (rents[role], modeled_state(pre_model)[role])
        for role in watched)
    rows = []
    for label, instruction, expect_ok, reason, signers, \
            model in multisig_account_init_cases(
                addresses, token_program_id):
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == rents[role]
                for role in watched),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
    final = previous
    final_model = rows[-1]["model"]
    imm170_data = final["src_immutable170"][1] or b""
    leg = {
        "note": "pinned "
                + ("Token-2022" if is_2022 else "SPL Token")
                + " bytes preloaded at its canonical id, "
                "as in the token legs; the token-account "
                "initialization forms naming a 2-of-3 "
                "multisig owner. InitializeAccount, "
                "InitializeAccount2, and InitializeAccount3 "
                "initialize byte-identically with no "
                "member signing, the rent-sysvar forms "
                "refuse a non-rent rent slot, and each "
                "source then moves only at threshold. An "
                "account naming a still-uninitialized "
                "multisig initializes and accepts funds, "
                "cannot move until the multisig "
                "initializes, and then moves under two "
                "members. "
                + ("InitializeImmutableOwner is refused "
                   "on a 165-byte account and accepted on "
                   "a 170-byte account before "
                   "initialization, writing the "
                   "ImmutableOwner tail; the owner then "
                   "cannot rotate even under two members, "
                   "while transfers under two members "
                   "succeed."
                   if is_2022 else
                   "InitializeImmutableOwner on a "
                   "165-byte account succeeds and writes "
                   "nothing, so the owner still rotates "
                   "under two members and the new single "
                   "owner moves the funds; a 170-byte "
                   "account is refused at every step and "
                   "never initializes.")
                + " Initialization against an "
                "uninitialized mint, an 82-byte "
                "wrong-length account, and a system-owned "
                "account are refused, an account holding "
                "lamports above rent initializes with "
                "the excess left as lamports, and "
                "InitializeImmutableOwner after "
                "initialization is refused. The fee "
                "payer is a separate key and signs no "
                "case as a member. An account created "
                "below rent exemption and mints carrying "
                "extensions are not exercised; not an "
                "audit",
        "token_program_id": token_program_id,
        "rent_sysvar": RENT_SYSVAR_ID,
        "multisig_len": MULTISIG_LEN,
        "members": [chain.b58encode(m) for m in members],
        "mint": chain.b58encode(mint),
        "dst": chain.b58encode(dst),
        "dst_owner": chain.b58encode(holder.pubkey),
        "multisig_account": chain.b58encode(multisig),
        "late_multisig_account":
            chain.b58encode(multisig_late),
        "immutable_len":
            MULTISIG_ACCOUNT_INIT_IMMUTABLE_LEN,
        "wrong_length":
            MULTISIG_ACCOUNT_INIT_WRONG_LENGTH,
        "excess_lamports":
            MULTISIG_ACCOUNT_INIT_EXCESS_LAMPORTS,
        "mint_amounts": dict(
            MULTISIG_ACCOUNT_INIT_MINT_AMOUNTS),
        "transfer_amounts": dict(
            MULTISIG_ACCOUNT_INIT_TRANSFER_AMOUNTS),
        "dst_amount_before":
            MULTISIG_ACCOUNT_INIT_DST_AMOUNT_BEFORE,
        "dst_amount_after": final_model["dst_amount"],
        "src_amounts_after": {
            shape: final_model[f"src_{shape}_amount"]
            for shape in shapes},
        "supply_after": final_model["supply"],
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "bytes_match": {
            role: final[role][1]
            == modeled_state(final_model)[role]
            for role in watched},
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "late_multisig_decoded":
            multisig_decode(final["multisig_late"][1]),
        "dst_decoded": behavior.decode_account(final["dst"][1])
                       if final["dst"][1] else None,
        "immutable165_decoded": behavior.decode_account(
            final["src_immutable165"][1])
            if final["src_immutable165"][1] else None,
        "immutable170_decoded": behavior.decode_account(
            imm170_data) if imm170_data else None,
        "immutable170_tail_hex":
            imm170_data[behavior.ACCOUNT_LEN:].hex(),
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["expect_ok"])
        and all(not r["unchanged"] for r in rows
                if r["expect_ok"] and r["label"]
                != "initialize-immutable-owner-165")
        and all(leg["bytes_match"].values()))
    return leg


# --- multisig mint-initialization forms leg -----------------------
# The mint-initialization surface the earlier multisig
# legs did not sample, against each pinned token
# program in turn: every earlier leg created its mint
# in setup through InitializeMint2 (data [20] plus
# decimals and the authorities, the mint account
# alone), so the legacy rent-sysvar InitializeMint
# form (data [0] plus decimals and the authorities,
# accounts mint and rent sysvar) was never exercised
# naming a multisig authority. Both forms initialize
# byte-identically naming a 2-of-3 multisig as mint
# and freeze authority, with no member signing: the
# fee payer alone creates a mint whose authorities
# never consented to it, the rent-sysvar form refuses
# a non-rent account in the rent slot, and
# re-initialization through either form is refused.
# Minting and freeze/thaw on the legacy-form mint
# then move only at threshold. A mint initialized
# with no freeze authority mints at threshold but
# cannot be frozen even by two members: there is no
# freeze authority to satisfy. The decimals byte is
# stored verbatim at both edges, 0 and 255, and is
# live: MintToChecked against the 255-decimals mint
# is refused with decimals 6 and mints at threshold
# with decimals 255. A mint naming a
# still-uninitialized multisig as both authorities
# initializes, its token account initializes, but
# minting and freezing are refused
# UninitializedAccount while the multisig is
# uninitialized, and minting succeeds at threshold
# once it initializes -- a live mint whose authority
# does not exist yet, pinned as observed in both
# programs. Both refuse a 165-byte wrong-length
# account (the token account length, not the
# 82-byte mint length) and a system-owned 82-byte
# account (the system-owned error kind diverges, as
# in the earlier initialization legs), and both
# accept a mint holding lamports above rent with the
# excess left as lamports and no freeze authority.
# Every refusal leaves every watched account's bytes
# and lamports unchanged; exact modeled bytes and
# lamports are compared after every case. A mint
# created below rent exemption (the runtime refuses
# the create itself on this backend) and mints
# carrying extensions are not exercised.
MULTISIG_MINT_INIT_DECIMALS = {
    "legacy": 6, "mint2": 6, "nofreeze": 6,
    "dec0": 0, "dec255": 255, "late": 6, "excess": 6}
MULTISIG_MINT_INIT_MINT_AMOUNTS = {
    "legacy": 1_000_000, "mint2": 900_000,
    "nofreeze": 800_000, "dec255": 700_000,
    "late": 600_000}
MULTISIG_MINT_INIT_REFUSAL_AMOUNT = 10_001
MULTISIG_MINT_INIT_WRONG_LENGTH = 165
MULTISIG_MINT_INIT_EXCESS_LAMPORTS = 12_345


def initialize_mint_legacy_instruction(
        mint, decimals, mint_authority, freeze_authority,
        rent_account=None,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Legacy InitializeMint instruction tuple. Pure.
    Data is [0, decimals] plus the mint authority
    pubkey and the freeze authority as a one-byte
    COption tag plus pubkey when present; accounts
    are the mint writable and the rent sysvar
    readonly, neither authority signing.
    rent_account overrides the rent slot, for the
    wrong-rent refusal."""
    rent = rent_account if rent_account is not None \
        else chain.b58decode(RENT_SYSVAR_ID)
    freeze = b"\x00" if freeze_authority is None \
        else b"\x01" + freeze_authority
    return (chain.b58decode(token_program_id),
            [(mint, False, True), (rent, False, False)],
            bytes([0, decimals]) + mint_authority + freeze)


def initialize_mint2_instruction(
        mint, decimals, mint_authority, freeze_authority,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """InitializeMint2 instruction tuple. Pure. Data
    is [20, decimals] plus the mint authority pubkey
    and the freeze authority COption, as in the
    legacy form; the mint account alone, writable,
    with no rent account -- the form every earlier
    leg's setup used, sampled here as a case in its
    own right."""
    freeze = b"\x00" if freeze_authority is None \
        else b"\x01" + freeze_authority
    return (chain.b58decode(token_program_id),
            [(mint, False, True)],
            bytes([20, decimals]) + mint_authority + freeze)


def multisig_mint_init_cases(
        addresses,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. addresses carries holder,
    mallory, member_a..member_c, the initialized
    2-of-3 multisig, a second multisig account left
    uninitialized for the late segment, one mint per
    shape (legacy, mint2, nofreeze, dec0, dec255,
    late, excess), one holder token account per
    funded shape (legacy, mint2, nofreeze, dec255,
    late), and the rejected mints (165-byte
    wrong-length, 82-byte system-owned). Model is
    the exact state after the case: which mints and
    token accounts are initialized, each funded
    shape's supply and account amount, the legacy
    account's state (1 initialized, 2 frozen), and
    whether the late multisig is initialized. The
    two pinned programs agree on every outcome in
    this leg; only the system-owned refusal's error
    kind diverges, which the gate states per program.
    Each refusal differs from a succeeding instruction
    in one respect -- rent slot, repetition, signer
    set, freeze authority presence, decimals byte,
    initialization order, account length, or account
    owner -- so the refusal is attributable to that
    one difference."""
    members = [addresses[role] for role in
               ("member_a", "member_b", "member_c")]
    a, b, c = members
    holder, mallory = addresses["holder"], addresses["mallory"]
    multisig = addresses["multisig"]
    multisig_late = addresses["multisig_late"]
    mint_shapes = ("legacy", "mint2", "nofreeze", "dec0",
                   "dec255", "late", "excess")
    funded = ("legacy", "mint2", "nofreeze", "dec255",
              "late")
    before = {f"mint_{shape}_initialized": False
              for shape in mint_shapes}
    before.update({f"acct_{shape}_initialized": False
                   for shape in funded})
    before.update({f"supply_{shape}": 0 for shape in funded})
    before.update({f"acct_{shape}_amount": 0
                   for shape in funded})
    before.update({"acct_legacy_state": 1,
                   "multisig_late_initialized": False})

    def step(model, **changes):
        return {**model, **changes}

    def minted(model, shape):
        amount = MULTISIG_MINT_INIT_MINT_AMOUNTS[shape]
        return step(
            model,
            **{f"supply_{shape}":
               model[f"supply_{shape}"] + amount,
               f"acct_{shape}_amount":
               model[f"acct_{shape}_amount"] + amount})

    legacy_live = step(before, mint_legacy_initialized=True)
    legacy_acct = step(legacy_live,
                       acct_legacy_initialized=True)
    legacy_funded = minted(legacy_acct, "legacy")
    legacy_frozen = step(legacy_funded, acct_legacy_state=2)
    mint2_live = step(legacy_funded,
                      mint_mint2_initialized=True)
    mint2_acct = step(mint2_live, acct_mint2_initialized=True)
    mint2_funded = minted(mint2_acct, "mint2")
    nofreeze_live = step(mint2_funded,
                         mint_nofreeze_initialized=True)
    nofreeze_acct = step(nofreeze_live,
                         acct_nofreeze_initialized=True)
    nofreeze_funded = minted(nofreeze_acct, "nofreeze")
    dec0_live = step(nofreeze_funded,
                     mint_dec0_initialized=True)
    dec255_live = step(dec0_live,
                       mint_dec255_initialized=True)
    dec255_acct = step(dec255_live,
                       acct_dec255_initialized=True)
    dec255_funded = minted(dec255_acct, "dec255")
    late_live = step(dec255_funded,
                     mint_late_initialized=True)
    late_acct = step(late_live, acct_late_initialized=True)
    late_ms_live = step(late_acct,
                        multisig_late_initialized=True)
    late_funded = minted(late_ms_live, "late")
    excess_live = step(late_funded,
                       mint_excess_initialized=True)

    def mint(shape):
        return addresses[f"mint_{shape}"]

    def acct(shape):
        return addresses[f"acct_{shape}"]

    def init_mint(shape, authority, freeze_authority,
                  legacy=False, rent_account=None):
        decimals = MULTISIG_MINT_INIT_DECIMALS[shape]
        if legacy:
            return initialize_mint_legacy_instruction(
                mint(shape), decimals, authority,
                freeze_authority, rent_account=rent_account,
                token_program_id=token_program_id)
        return initialize_mint2_instruction(
            mint(shape), decimals, authority,
            freeze_authority, token_program_id)

    def init_acct(shape):
        return initialize_account3_instruction(
            acct(shape), mint(shape), holder,
            token_program_id)

    def mint_to(shape, signer_accounts, amount=None,
                authority=None):
        return multisig_mint_instruction(
            mint(shape), acct(shape),
            multisig if authority is None else authority,
            signer_accounts,
            MULTISIG_MINT_INIT_REFUSAL_AMOUNT
            if amount is None else amount,
            token_program_id)

    def funded_mint(shape, signer_accounts, authority=None):
        return mint_to(
            shape, signer_accounts,
            MULTISIG_MINT_INIT_MINT_AMOUNTS[shape], authority)

    def freeze(shape, signer_accounts, thaw=False,
               authority=None):
        return multisig_freeze_instruction(
            acct(shape), mint(shape),
            multisig if authority is None else authority,
            signer_accounts, token_program_id, thaw=thaw)

    return [
        ("initialize-mint-legacy-wrong-rent",
         init_mint("legacy", multisig, multisig,
                   legacy=True, rent_account=mallory),
         False, "the rent slot holds a non-rent account",
         (), before),
        ("initialize-mint-legacy",
         init_mint("legacy", multisig, multisig,
                   legacy=True),
         True, None, (), legacy_live),
        ("reinitialize-mint-legacy",
         init_mint("legacy", multisig, multisig,
                   legacy=True),
         False, "mint is already initialized",
         (), legacy_live),
        ("reinitialize-mint2-on-legacy",
         init_mint("legacy", multisig, multisig),
         False, "mint is already initialized",
         (), legacy_live),
        ("initialize-account-legacy", init_acct("legacy"),
         True, None, (), legacy_acct),
        ("mint-legacy-one-member",
         mint_to("legacy", [(a, True)]),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), legacy_acct),
        ("mint-legacy-two-members",
         funded_mint("legacy", [(a, True), (b, True)]),
         True, None, ("member_a", "member_b"),
         legacy_funded),
        ("freeze-legacy-one-member",
         freeze("legacy", [(a, True)]),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), legacy_funded),
        ("freeze-legacy-two-members",
         freeze("legacy", [(b, True), (c, True)]),
         True, None, ("member_b", "member_c"),
         legacy_frozen),
        ("thaw-legacy-one-member",
         freeze("legacy", [(a, True)], thaw=True),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), legacy_frozen),
        ("thaw-legacy-two-members",
         freeze("legacy", [(a, True), (c, True)],
                thaw=True),
         True, None, ("member_a", "member_c"),
         legacy_funded),
        ("initialize-mint2",
         init_mint("mint2", multisig, multisig),
         True, None, (), mint2_live),
        ("initialize-account-mint2", init_acct("mint2"),
         True, None, (), mint2_acct),
        ("mint-mint2-two-members",
         funded_mint("mint2", [(b, True), (c, True)]),
         True, None, ("member_b", "member_c"),
         mint2_funded),
        ("initialize-mint2-no-freeze-authority",
         init_mint("nofreeze", multisig, None),
         True, None, (), nofreeze_live),
        ("initialize-account-nofreeze",
         init_acct("nofreeze"),
         True, None, (), nofreeze_acct),
        ("mint-nofreeze-two-members",
         funded_mint("nofreeze", [(a, True), (b, True)]),
         True, None, ("member_a", "member_b"),
         nofreeze_funded),
        ("freeze-nofreeze-two-members",
         freeze("nofreeze", [(a, True), (b, True)]),
         False, "the mint has no freeze authority",
         ("member_a", "member_b"), nofreeze_funded),
        ("initialize-mint2-decimals-zero",
         init_mint("dec0", multisig, multisig),
         True, None, (), dec0_live),
        ("initialize-mint2-decimals-255",
         init_mint("dec255", multisig, multisig),
         True, None, (), dec255_live),
        ("initialize-account-dec255", init_acct("dec255"),
         True, None, (), dec255_acct),
        ("mint-checked-dec255-wrong-decimals",
         multisig_mint_checked_instruction(
             mint("dec255"), acct("dec255"), multisig,
             [(a, True), (b, True)],
             MULTISIG_MINT_INIT_REFUSAL_AMOUNT,
             token_program_id,
             decimals=behavior.DECIMALS),
         False, "the decimals byte does not match the "
                "mint's 255",
         ("member_a", "member_b"), dec255_acct),
        ("mint-checked-dec255-two-members",
         multisig_mint_checked_instruction(
             mint("dec255"), acct("dec255"), multisig,
             [(a, True), (c, True)],
             MULTISIG_MINT_INIT_MINT_AMOUNTS["dec255"],
             token_program_id, decimals=255),
         True, None, ("member_a", "member_c"),
         dec255_funded),
        ("initialize-mint2-late-multisig-authority",
         init_mint("late", multisig_late, multisig_late),
         True, None, (), late_live),
        ("initialize-account-late", init_acct("late"),
         True, None, (), late_acct),
        ("mint-late-before-multisig-init",
         mint_to("late", [(a, True), (b, True)],
                 authority=multisig_late),
         False, "the mint authority multisig account is "
                "still uninitialized",
         ("member_a", "member_b"), late_acct),
        ("freeze-late-before-multisig-init",
         freeze("late", [(a, True), (b, True)],
                authority=multisig_late),
         False, "the freeze authority multisig account "
                "is still uninitialized",
         ("member_a", "member_b"), late_acct),
        ("initialize-multisig-late",
         initialize_multisig_instruction(
             multisig_late, members, MULTISIG_M,
             token_program_id),
         True, None, (), late_ms_live),
        ("mint-late-two-members",
         funded_mint("late", [(b, True), (c, True)],
                     authority=multisig_late),
         True, None, ("member_b", "member_c"),
         late_funded),
        ("initialize-mint-wrong-length",
         initialize_mint2_instruction(
             addresses["mint_wrong_length"],
             behavior.DECIMALS, multisig, multisig,
             token_program_id),
         False, "a 165-byte account is not the 82-byte "
                "mint length",
         (), late_funded),
        ("initialize-mint-system-owned",
         initialize_mint2_instruction(
             addresses["mint_system_owned"],
             behavior.DECIMALS, multisig, multisig,
             token_program_id),
         False, "the account is owned by the system "
                "program, not the token program",
         (), late_funded),
        ("initialize-mint2-excess-lamports",
         init_mint("excess", multisig, None),
         True, None, (), excess_live),
    ]


def _multisig_mint_init_leg(
        url, payer,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Multisig mint-initialization forms on the
    validator.

    Setup creates an initialized 2-of-3 multisig, a
    second multisig account left uninitialized, one
    uninitialized mint per shape (the excess mint
    holding lamports above rent), one uninitialized
    holder token account per funded shape, and the
    rejected mints (165-byte wrong-length, 82-byte
    system-owned). The multisig_mint_init_cases
    sequence then runs as signed transactions with
    the validator payer as fee payer only; bytes and
    lamports of every watched account are read back
    after every case and compared to the exact
    modeled state, refusals included. Run for both
    pinned token programs; the outcomes agree, only
    the system-owned refusal's error kind diverges.
    A mint created below rent exemption and mints
    carrying extensions are not exercised here."""
    token_key = chain.b58decode(token_program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    suffix = "-2022" if is_2022 else ""

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-mint-init{suffix}-{name}"
            .encode()).digest())

    member_kps = {role: throwaway(role.replace("_", "-"))
                  for role in ("member_a", "member_b",
                               "member_c")}
    mallory = throwaway("mallory")
    holder = throwaway("holder")
    mint_shapes = ("legacy", "mint2", "nofreeze", "dec0",
                   "dec255", "late", "excess")
    funded = ("legacy", "mint2", "nofreeze", "dec255",
              "late")
    account_kps = {
        role: throwaway(role.replace("_", "-"))
        for role in ("multisig", "multisig_late",
                     *(f"mint_{shape}"
                       for shape in mint_shapes),
                     *(f"acct_{shape}" for shape in funded),
                     "mint_wrong_length",
                     "mint_system_owned")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"multisig": MULTISIG_LEN,
              "multisig_late": MULTISIG_LEN,
              "mint_wrong_length":
                  MULTISIG_MINT_INIT_WRONG_LENGTH}
    for shape in mint_shapes:
        spaces[f"mint_{shape}"] = behavior.MINT_LEN
    for shape in funded:
        spaces[f"acct_{shape}"] = behavior.ACCOUNT_LEN
    spaces["mint_system_owned"] = behavior.MINT_LEN
    rents = {}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        lamports = rent + (
            MULTISIG_MINT_INIT_EXCESS_LAMPORTS
            if role == "mint_excess" else 0)
        rents[role] = lamports
        owner = system_key if role == "mint_system_owned" \
            else token_key
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, lamports, spaces[role])
            + owner)])
    multisig = account_kps["multisig"].pubkey
    multisig_late = account_kps["multisig_late"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    send_step("initialize-multisig", [payer], [
        initialize_multisig_instruction(
            multisig, members, MULTISIG_M,
            token_program_id)])

    def modeled_mint(shape, model):
        if not model[f"mint_{shape}_initialized"]:
            return bytes(behavior.MINT_LEN)
        authority = multisig_late if shape == "late" \
            else multisig
        freeze_authority = None if shape in (
            "nofreeze", "excess") else authority
        return behavior.encode_mint({
            "initialized": True,
            "decimals": MULTISIG_MINT_INIT_DECIMALS[shape],
            "supply": model.get(f"supply_{shape}", 0),
            "mint_authority": authority,
            "freeze_authority": freeze_authority})

    def modeled_acct(shape, model):
        if not model[f"acct_{shape}_initialized"]:
            return bytes(behavior.ACCOUNT_LEN)
        return behavior.encode_account({
            "initialized": True,
            "mint": account_kps[f"mint_{shape}"].pubkey,
            "owner": holder.pubkey,
            "amount": model[f"acct_{shape}_amount"],
            "delegate": None,
            "state": model["acct_legacy_state"]
                     if shape == "legacy" else 1,
            "is_native": None, "delegated_amount": 0,
            "close_authority": None})

    def modeled_state(model):
        state = {
            "multisig": multisig_bytes(MULTISIG_M, members),
            "multisig_late": multisig_bytes(
                MULTISIG_M, members,
                initialized=model[
                    "multisig_late_initialized"]),
            "mint_wrong_length": bytes(
                MULTISIG_MINT_INIT_WRONG_LENGTH),
            "mint_system_owned": bytes(behavior.MINT_LEN),
        }
        for shape in mint_shapes:
            state[f"mint_{shape}"] = modeled_mint(
                shape, model)
        for shape in funded:
            state[f"acct_{shape}"] = modeled_acct(
                shape, model)
        return state

    watched = {role: kp.pubkey
               for role, kp in account_kps.items()}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    addresses = {
        **watched, "mallory": mallory.pubkey,
        "holder": holder.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    signer_kps = {**member_kps, "mallory": mallory,
                  "holder": holder}
    previous = snapshot()
    pre_model = {f"mint_{shape}_initialized": False
                 for shape in mint_shapes}
    pre_model.update({f"acct_{shape}_initialized": False
                      for shape in funded})
    pre_model.update({f"supply_{shape}": 0
                      for shape in funded})
    pre_model.update({f"acct_{shape}_amount": 0
                      for shape in funded})
    pre_model.update({"acct_legacy_state": 1,
                      "multisig_late_initialized": False})
    pre_state_match = all(
        previous[role]
        == (rents[role], modeled_state(pre_model)[role])
        for role in watched)
    rows = []
    for label, instruction, expect_ok, reason, signers, \
            model in multisig_mint_init_cases(
                addresses, token_program_id):
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == rents[role]
                for role in watched),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
    final = previous
    final_model = rows[-1]["model"]
    leg = {
        "note": "pinned "
                + ("Token-2022" if is_2022 else "SPL Token")
                + " bytes preloaded at its canonical id, "
                "as in the token legs; the "
                "mint-initialization forms naming a "
                "2-of-3 multisig as mint and freeze "
                "authority. InitializeMint and "
                "InitializeMint2 initialize "
                "byte-identically with no member "
                "signing, the rent-sysvar form refuses "
                "a non-rent rent slot, "
                "re-initialization through either form "
                "is refused, and minting and "
                "freeze/thaw on the legacy-form mint "
                "move only at threshold. A mint with "
                "no freeze authority mints at "
                "threshold but cannot be frozen even "
                "by two members. The decimals byte is "
                "stored verbatim at 0 and 255 and is "
                "live: MintToChecked against the "
                "255-decimals mint is refused with "
                "decimals 6 and mints with decimals "
                "255. A mint naming a "
                "still-uninitialized multisig as both "
                "authorities initializes and its "
                "account initializes, but minting and "
                "freezing are refused until the "
                "multisig initializes, after which "
                "minting succeeds at threshold. A "
                "165-byte wrong-length account and a "
                "system-owned account are refused, "
                "and a mint holding lamports above "
                "rent initializes with the excess "
                "left as lamports. The fee payer is a "
                "separate key and signs no case as a "
                "member. A mint created below rent "
                "exemption and mints carrying "
                "extensions are not exercised; not "
                "an audit",
        "token_program_id": token_program_id,
        "rent_sysvar": RENT_SYSVAR_ID,
        "multisig_len": MULTISIG_LEN,
        "members": [chain.b58encode(m) for m in members],
        "holder": chain.b58encode(holder.pubkey),
        "multisig_account": chain.b58encode(multisig),
        "late_multisig_account":
            chain.b58encode(multisig_late),
        "decimals": dict(MULTISIG_MINT_INIT_DECIMALS),
        "mint_amounts": dict(
            MULTISIG_MINT_INIT_MINT_AMOUNTS),
        "wrong_length": MULTISIG_MINT_INIT_WRONG_LENGTH,
        "excess_lamports":
            MULTISIG_MINT_INIT_EXCESS_LAMPORTS,
        "supplies_after": {
            shape: final_model[f"supply_{shape}"]
            for shape in funded},
        "acct_amounts_after": {
            shape: final_model[f"acct_{shape}_amount"]
            for shape in funded},
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "bytes_match": {
            role: final[role][1]
            == modeled_state(final_model)[role]
            for role in watched},
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "late_multisig_decoded":
            multisig_decode(final["multisig_late"][1]),
        "mints_decoded": {
            shape: behavior.decode_mint(
                final[f"mint_{shape}"][1])
            if final[f"mint_{shape}"][1] else None
            for shape in mint_shapes},
        "accts_decoded": {
            shape: behavior.decode_account(
                final[f"acct_{shape}"][1])
            if final[f"acct_{shape}"][1] else None
            for shape in funded},
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["expect_ok"])
        and all(not r["unchanged"] for r in rows
                if r["expect_ok"])
        and all(leg["bytes_match"].values()))
    return leg


# --- multisig query (return-data) leg ------------------------------
# The three core token instructions no earlier leg sampled,
# against each pinned token program in turn:
# GetAccountDataSize (data [21], the mint readonly),
# AmountToUiAmount (data [23] plus a u64 amount, the mint
# readonly), and UiAmountToAmount (data [24] plus a UTF-8
# decimal string, the mint readonly). All three answer
# through return data and write nothing, so this leg's
# successes leave every watched account's bytes and
# lamports unchanged exactly like its refusals, and the
# exact return bytes are compared after every case. The
# mints name a 2-of-3 multisig as mint and freeze
# authority and the decimals-6 account is multisig-owned
# and funded at threshold in setup, but no query needs a
# member: the fee payer alone reads the account size and
# both amount conversions, a nonmember signing changes
# nothing, and one member signing changes nothing either
# -- the conversions are public arithmetic on the mint's
# decimals byte, not authority checks. GetAccountDataSize
# answers 165 (the plain account length) at decimals 6,
# 0, and 255 alike. AmountToUiAmount trims trailing
# fractional zeros ("1", not "1.000000"), keeps the
# smallest unit at decimals 6 and at 255 (a 257-byte
# string), and formats the u64 maximum exactly.
# UiAmountToAmount is its inverse at those points and
# parses leniently where the string is unambiguous:
# "+1", a bare "+" (zero), ".5", and "1." all parse,
# while excess precision for the decimals byte, an empty
# string, a negative, exponent notation, a fraction on a
# decimals-0 mint, a whole unit on a decimals-255 mint
# (which would overflow the u64 by scale), and one unit
# past the u64 maximum are refused InvalidArgument, and
# invalid UTF-8 is refused Custom. An uninitialized mint,
# a token account or the multisig itself in the mint
# slot, a system-owned mint, a mint owned by the other
# token program, and a missing mint account are refused
# for the size query, and the uninitialized mint for
# both conversions. The pinned programs diverge on
# malformed instruction data, pinned per program like
# the native leg: the SPL Token bytes ignore a trailing
# byte after GetAccountDataSize and after
# AmountToUiAmount's amount and answer anyway, where
# the Token-2022 bytes refuse both (InvalidAccountData
# and InvalidInstructionData), and a truncated
# AmountToUiAmount amount is Custom on the SPL bytes
# and InvalidInstructionData on Token-2022 -- stated as
# observed, not as a claim about other versions.
# Mints carrying extensions (whose required account
# size GetAccountDataSize would report above 165 on
# Token-2022) are not exercised.
MULTISIG_QUERY_DECIMALS = {"dec6": 6, "dec0": 0, "dec255": 255}
MULTISIG_QUERY_MINTED_AMOUNT = 1_234_567
MULTISIG_QUERY_ACCOUNT_SIZE = 165


def get_account_data_size_instruction(
        mint, token_program_id=behavior.TOKEN_PROGRAM_ID,
        trailing=b"", program_id=None):
    """GetAccountDataSize instruction tuple. Pure. Data
    is [21] plus any trailing bytes; the mint alone,
    readonly, or no accounts when mint is None (the
    missing-account refusal). program_id overrides the
    program named, for the cross-program refusal."""
    return (chain.b58decode(program_id or token_program_id),
            [] if mint is None else [(mint, False, False)],
            bytes([21]) + trailing)


def amount_to_ui_amount_instruction(
        mint, amount,
        token_program_id=behavior.TOKEN_PROGRAM_ID,
        trailing=b"", truncate=0):
    """AmountToUiAmount instruction tuple. Pure. Data
    is [23] plus the u64 amount little-endian, minus
    truncate trailing bytes of that amount, plus any
    trailing bytes; the mint alone, readonly."""
    data = bytes([23]) + struct.pack("<Q", amount)
    if truncate:
        data = data[:-truncate]
    return (chain.b58decode(token_program_id),
            [(mint, False, False)], data + trailing)


def ui_amount_to_amount_instruction(
        mint, text,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """UiAmountToAmount instruction tuple. Pure. Data
    is [24] plus the decimal string's bytes verbatim
    (text may be str or raw bytes, for the invalid
    UTF-8 refusal); the mint alone, readonly."""
    if isinstance(text, str):
        text = text.encode()
    return (chain.b58decode(token_program_id),
            [(mint, False, False)], bytes([24]) + text)


def multisig_query_cases(
        addresses,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """(label, instruction, expect_ok, reason, signers,
    model, expected_return) rows. Pure. addresses
    carries mallory, member_a..member_c, the initialized
    2-of-3 multisig, one initialized mint per decimals
    shape (dec6, dec0, dec255) naming the multisig as
    mint and freeze authority, the multisig-owned
    decimals-6 account funded in setup, and the
    rejected mints (uninitialized, system-owned).
    Model is the exact state after the case, which no
    query changes: the decimals-6 supply and account
    amount from setup. expected_return is the exact
    return-data bytes a success answers, or None for a
    refusal, which answers nothing. The two pinned
    programs agree except on trailing instruction
    bytes, which the SPL bytes ignore and the
    Token-2022 bytes refuse, so those two cases'
    outcomes branch on the program here; the truncated
    amount's error kind diverges at runtime and is
    stated in the gate. Each refusal differs from a
    succeeding instruction in one respect -- mint
    slot, account count, program named, data shape, or
    string shape -- so the refusal is attributable to
    that one difference."""
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    other_program_id = behavior.TOKEN_PROGRAM_ID \
        if is_2022 else behavior.TOKEN_2022_PROGRAM_ID
    model = {"supply_dec6": MULTISIG_QUERY_MINTED_AMOUNT,
             "acct_amount": MULTISIG_QUERY_MINTED_AMOUNT}
    size = struct.pack("<Q", MULTISIG_QUERY_ACCOUNT_SIZE)
    dec255_one = ("0." + "0" * 254 + "1").encode()

    def mint(shape):
        return addresses[f"mint_{shape}"]

    def gads(target, **kwargs):
        return get_account_data_size_instruction(
            target, token_program_id, **kwargs)

    def amt2ui(shape, amount, **kwargs):
        return amount_to_ui_amount_instruction(
            mint(shape), amount, token_program_id, **kwargs)

    def ui2amt(shape, text):
        return ui_amount_to_amount_instruction(
            mint(shape), text, token_program_id)

    def u64(value):
        return struct.pack("<Q", value)

    return [
        ("get-account-data-size-dec6", gads(mint("dec6")),
         True, None, (), model, size),
        ("get-account-data-size-dec0", gads(mint("dec0")),
         True, None, (), model, size),
        ("get-account-data-size-dec255", gads(mint("dec255")),
         True, None, (), model, size),
        ("get-account-data-size-uninitialized-mint",
         gads(addresses["mint_uninitialized"]),
         False, "the mint is uninitialized", (), model, None),
        ("get-account-data-size-system-owned-mint",
         gads(addresses["mint_system_owned"]),
         False, "the mint is owned by the system program",
         (), model, None),
        ("get-account-data-size-account-as-mint",
         gads(addresses["acct"]),
         False, "a token account is not a mint",
         (), model, None),
        ("get-account-data-size-multisig-as-mint",
         gads(addresses["multisig"]),
         False, "the multisig account is not a mint",
         (), model, None),
        ("get-account-data-size-no-accounts", gads(None),
         False, "the mint account is missing",
         (), model, None),
        ("get-account-data-size-cross-program-mint",
         gads(mint("dec6"), program_id=other_program_id),
         False, "the mint is owned by the other token "
                "program", (), model, None),
        ("get-account-data-size-trailing-byte",
         gads(mint("dec6"), trailing=b"\x00"),
         not is_2022,
         "a trailing byte after the instruction tag"
         if is_2022 else None,
         (), model, None if is_2022 else size),
        ("get-account-data-size-mallory-signs",
         gads(mint("dec6")), True, None, ("mallory",),
         model, size),
        ("amount-to-ui-amount-zero", amt2ui("dec6", 0),
         True, None, (), model, b"0"),
        ("amount-to-ui-amount-one-unit", amt2ui("dec6", 1),
         True, None, (), model, b"0.000001"),
        ("amount-to-ui-amount-minted",
         amt2ui("dec6", MULTISIG_QUERY_MINTED_AMOUNT),
         True, None, ("member_a",), model, b"1.234567"),
        ("amount-to-ui-amount-whole", amt2ui("dec6", 1_000_000),
         True, None, (), model, b"1"),
        ("amount-to-ui-amount-max-dec6",
         amt2ui("dec6", 2 ** 64 - 1),
         True, None, (), model, b"18446744073709.551615"),
        ("amount-to-ui-amount-dec0", amt2ui("dec0", 123),
         True, None, (), model, b"123"),
        ("amount-to-ui-amount-dec255-one-unit",
         amt2ui("dec255", 1),
         True, None, (), model, dec255_one),
        ("amount-to-ui-amount-uninitialized-mint",
         amount_to_ui_amount_instruction(
             addresses["mint_uninitialized"], 5,
             token_program_id),
         False, "the mint is uninitialized", (), model, None),
        ("amount-to-ui-amount-truncated",
         amt2ui("dec6", 5, truncate=6),
         False, "the amount is truncated to two bytes",
         (), model, None),
        ("amount-to-ui-amount-trailing-byte",
         amt2ui("dec6", 5, trailing=b"\x00"),
         not is_2022,
         "a trailing byte after the amount"
         if is_2022 else None,
         (), model, None if is_2022 else b"0.000005"),
        ("ui-amount-to-amount-zero", ui2amt("dec6", "0"),
         True, None, (), model, u64(0)),
        ("ui-amount-to-amount-minted",
         ui2amt("dec6", "1.234567"),
         True, None, (), model,
         u64(MULTISIG_QUERY_MINTED_AMOUNT)),
        ("ui-amount-to-amount-one-unit",
         ui2amt("dec6", "0.000001"),
         True, None, (), model, u64(1)),
        ("ui-amount-to-amount-excess-precision",
         ui2amt("dec6", "0.0000001"),
         False, "seven fractional digits at decimals 6",
         (), model, None),
        ("ui-amount-to-amount-leading-plus",
         ui2amt("dec6", "+1"),
         True, None, (), model, u64(1_000_000)),
        ("ui-amount-to-amount-plus-only",
         ui2amt("dec6", "+"),
         True, None, (), model, u64(0)),
        ("ui-amount-to-amount-leading-dot",
         ui2amt("dec6", ".5"),
         True, None, (), model, u64(500_000)),
        ("ui-amount-to-amount-trailing-dot",
         ui2amt("dec6", "1."),
         True, None, (), model, u64(1_000_000)),
        ("ui-amount-to-amount-empty", ui2amt("dec6", ""),
         False, "the string is empty", (), model, None),
        ("ui-amount-to-amount-negative",
         ui2amt("dec6", "-1"),
         False, "the string is negative", (), model, None),
        ("ui-amount-to-amount-exponent",
         ui2amt("dec6", "1e3"),
         False, "exponent notation is not a decimal string",
         (), model, None),
        ("ui-amount-to-amount-max",
         ui2amt("dec6", "18446744073709.551615"),
         True, None, (), model, u64(2 ** 64 - 1)),
        ("ui-amount-to-amount-overflow",
         ui2amt("dec6", "18446744073709.551616"),
         False, "one unit past the u64 maximum",
         (), model, None),
        ("ui-amount-to-amount-dec0-fraction",
         ui2amt("dec0", "1.5"),
         False, "a fraction at decimals 0", (), model, None),
        ("ui-amount-to-amount-dec255-one-unit",
         ui2amt("dec255", dec255_one),
         True, None, (), model, u64(1)),
        ("ui-amount-to-amount-dec255-whole",
         ui2amt("dec255", "1"),
         False, "a whole unit at decimals 255 overflows "
                "the u64 by scale", (), model, None),
        ("ui-amount-to-amount-invalid-utf8",
         ui2amt("dec6", b"\xff"),
         False, "the string is not valid UTF-8",
         (), model, None),
        ("ui-amount-to-amount-uninitialized-mint",
         ui_amount_to_amount_instruction(
             addresses["mint_uninitialized"], "1",
             token_program_id),
         False, "the mint is uninitialized", (), model, None),
    ]


def _multisig_query_leg(
        url, payer,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Multisig query (return-data) instructions on the
    validator.

    Setup creates an initialized 2-of-3 multisig, one
    initialized mint per decimals shape naming it as
    mint and freeze authority, its multisig-owned
    decimals-6 account funded at threshold, and the
    rejected mints (uninitialized, system-owned). The
    multisig_query_cases sequence then runs as signed
    transactions with the validator payer as fee payer
    only; bytes and lamports of every watched account
    are read back after every case and compared to the
    exact modeled state, and the return data parsed
    from getTransaction is compared byte for byte.
    Successes and refusals alike leave the watched
    accounts unchanged: these instructions write
    nothing. Run for both pinned token programs; they
    diverge only on trailing instruction bytes and the
    truncated amount's error kind. Mints carrying
    extensions are not exercised here."""
    token_key = chain.b58decode(token_program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    suffix = "-2022" if is_2022 else ""

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-query{suffix}-{name}"
            .encode()).digest())

    member_kps = {role: throwaway(role.replace("_", "-"))
                  for role in ("member_a", "member_b",
                               "member_c")}
    mallory = throwaway("mallory")
    shapes = tuple(MULTISIG_QUERY_DECIMALS)
    account_kps = {
        role: throwaway(role.replace("_", "-"))
        for role in ("multisig", "acct",
                     *(f"mint_{shape}" for shape in shapes),
                     "mint_uninitialized",
                     "mint_system_owned")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"multisig": MULTISIG_LEN,
              "acct": behavior.ACCOUNT_LEN}
    for shape in shapes:
        spaces[f"mint_{shape}"] = behavior.MINT_LEN
    spaces["mint_uninitialized"] = behavior.MINT_LEN
    spaces["mint_system_owned"] = behavior.MINT_LEN
    rents = {}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        rents[role] = rent
        owner = system_key if role == "mint_system_owned" \
            else token_key
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, spaces[role])
            + owner)])
    multisig = account_kps["multisig"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    send_step("initialize-multisig", [payer], [
        initialize_multisig_instruction(
            multisig, members, MULTISIG_M,
            token_program_id)])
    for shape in shapes:
        send_step(f"initialize-mint-{shape}", [payer], [
            initialize_mint2_instruction(
                account_kps[f"mint_{shape}"].pubkey,
                MULTISIG_QUERY_DECIMALS[shape],
                multisig, multisig, token_program_id)])
    send_step("initialize-account", [payer], [
        initialize_account3_instruction(
            account_kps["acct"].pubkey,
            account_kps["mint_dec6"].pubkey, multisig,
            token_program_id)])
    send_step("mint-at-threshold",
              [payer, member_kps["member_a"],
               member_kps["member_b"]], [
                  multisig_mint_instruction(
                      account_kps["mint_dec6"].pubkey,
                      account_kps["acct"].pubkey, multisig,
                      [(members[0], True), (members[1], True)],
                      MULTISIG_QUERY_MINTED_AMOUNT,
                      token_program_id)])

    def modeled_state(model):
        state = {
            "multisig": multisig_bytes(MULTISIG_M, members),
            "mint_uninitialized": bytes(behavior.MINT_LEN),
            "mint_system_owned": bytes(behavior.MINT_LEN),
            "acct": behavior.encode_account({
                "initialized": True,
                "mint": account_kps["mint_dec6"].pubkey,
                "owner": multisig,
                "amount": model["acct_amount"],
                "delegate": None, "state": 1,
                "is_native": None, "delegated_amount": 0,
                "close_authority": None}),
        }
        for shape in shapes:
            state[f"mint_{shape}"] = behavior.encode_mint({
                "initialized": True,
                "decimals": MULTISIG_QUERY_DECIMALS[shape],
                "supply": model["supply_dec6"]
                          if shape == "dec6" else 0,
                "mint_authority": multisig,
                "freeze_authority": multisig})
        return state

    watched = {role: kp.pubkey
               for role, kp in account_kps.items()}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    addresses = {
        **watched, "mallory": mallory.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    signer_kps = {**member_kps, "mallory": mallory}
    previous = snapshot()
    pre_model = {"supply_dec6": MULTISIG_QUERY_MINTED_AMOUNT,
                 "acct_amount": MULTISIG_QUERY_MINTED_AMOUNT}
    pre_state_match = all(
        previous[role]
        == (rents[role], modeled_state(pre_model)[role])
        for role in watched)
    rows = []
    for label, instruction, expect_ok, reason, signers, \
            model, expected_return in multisig_query_cases(
                addresses, token_program_id):
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        evidence = _tx_evidence(url, sig)
        returns = evidence["cpi"]["return_data"]
        actual_return = base64.b64decode(
            returns[0]["data_base64"]) \
            if len(returns) == 1 else None
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == rents[role]
                for role in watched),
            "model": model,
            "expected_return_base64":
                base64.b64encode(expected_return).decode()
                if expected_return is not None else None,
            "return_data_base64":
                base64.b64encode(actual_return).decode()
                if actual_return is not None else None,
            "return_program_id":
                returns[0]["program_id"]
                if len(returns) == 1 else None,
            "return_match":
                actual_return == expected_return
                and (expected_return is None
                     or (len(returns) == 1
                         and returns[0]["program_id"]
                         == token_program_id)),
            "evidence": evidence,
        })
        previous = after
    final = previous
    leg = {
        "note": "pinned "
                + ("Token-2022" if is_2022 else "SPL Token")
                + " bytes preloaded at its canonical id, "
                "as in the token legs; the three "
                "return-data query instructions "
                "GetAccountDataSize, AmountToUiAmount, "
                "and UiAmountToAmount against mints "
                "naming a 2-of-3 multisig as mint and "
                "freeze authority, the decimals-6 "
                "account multisig-owned and funded at "
                "threshold in setup. No query needs a "
                "member: the fee payer alone, a "
                "nonmember signing, and one member "
                "signing all read the same answers. "
                "GetAccountDataSize answers 165 at "
                "decimals 6, 0, and 255. "
                "AmountToUiAmount trims trailing "
                "fractional zeros, keeps the smallest "
                "unit at decimals 6 and 255, and "
                "formats the u64 maximum exactly; "
                "UiAmountToAmount inverts those points "
                "and parses \"+1\", a bare \"+\" as "
                "zero, \".5\", and \"1.\", while excess "
                "precision, an empty or negative or "
                "exponent string, a fraction at "
                "decimals 0, a whole unit at decimals "
                "255, and one unit past the u64 "
                "maximum are refused, as are an "
                "uninitialized, system-owned, or "
                "cross-program mint, a token account "
                "or the multisig in the mint slot, a "
                "missing mint account, and invalid "
                "UTF-8. "
                + ("The Token-2022 bytes refuse a "
                   "trailing byte after either "
                   "instruction that takes data, where "
                   "the SPL Token bytes ignore it and "
                   "answer. "
                   if is_2022 else
                   "The SPL Token bytes ignore a "
                   "trailing byte after either "
                   "instruction that takes data and "
                   "answer anyway, where the "
                   "Token-2022 bytes refuse it. ")
                + "Successes and refusals alike leave "
                "every watched account's bytes and "
                "lamports unchanged, and the exact "
                "return bytes are compared after "
                "every case. The fee payer is a "
                "separate key. Mints carrying "
                "extensions are not exercised; not "
                "an audit",
        "token_program_id": token_program_id,
        "multisig_len": MULTISIG_LEN,
        "members": [chain.b58encode(m) for m in members],
        "multisig_account": chain.b58encode(multisig),
        "decimals": dict(MULTISIG_QUERY_DECIMALS),
        "minted_amount": MULTISIG_QUERY_MINTED_AMOUNT,
        "account_size": MULTISIG_QUERY_ACCOUNT_SIZE,
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "bytes_match": {
            role: final[role][1]
            == modeled_state(pre_model)[role]
            for role in watched},
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "mints_decoded": {
            shape: behavior.decode_mint(
                final[f"mint_{shape}"][1])
            for shape in shapes},
        "acct_decoded": behavior.decode_account(
            final["acct"][1]),
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"]
                and r["return_match"] for r in rows)
        and all(r["unchanged"] for r in rows)
        and all(leg["bytes_match"].values()))
    return leg


# --- pinned token multisig instruction-data-shape legs ----------
# Same pinned SPL Token / Token-2022 bytes, same 2-of-3
# multisig, but the sampled surface is the instruction
# data itself: empty data, unknown tags, truncated
# amounts and authority pubkeys, an invalid authority
# type and COption tag, and trailing bytes after
# otherwise exact instructions. Every case differs from
# a succeeding instruction in the data bytes alone --
# the account list and signer set are the succeeding
# form's -- so each outcome is attributable to the data
# shape. The query leg already showed the programs
# diverge on trailing bytes for the return-data
# instructions; this leg asks whether that divergence
# is general across the state-changing instructions,
# with follow-up cases (delegate spend, thaw, mint by
# the former and the new authority, a normal close)
# reading back whichever state the trailing-byte cases
# actually left. Exact bytes and lamports of every
# watched account are compared after every case.
MULTISIG_DATA_SHAPES_SRC_AMOUNT = 1_000_000
MULTISIG_DATA_SHAPES_DST_AMOUNT_BEFORE = 7
MULTISIG_DATA_SHAPES_APPROVED_AMOUNT = 400_000
MULTISIG_DATA_SHAPES_OVERWRITE_AMOUNT = 123_456
MULTISIG_DATA_SHAPES_DELEGATE_SPENT = 23_456


def with_instruction_data(instruction, data):
    """Same instruction tuple with its data replaced.
    Pure. The account list is untouched, so a reshaped
    case differs from the base instruction in the data
    bytes alone."""
    program, accounts, _data = instruction
    return (program, accounts, data)


def multisig_data_shapes_cases(
        addresses,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. The multisig is already
    initialized 2-of-3 and is mint and freeze authority
    and the source and close-account owner; the holder
    owns the destination. Model is the exact state
    after the case: supply, source and destination
    amounts, delegate presence and delegated amount
    (with the stale delegate slot the SPL bytes leave
    after Revoke), source state, mint authority, and
    whether the close account is closed. Trailing-byte
    cases split by instruction shape: the SPL bytes
    ignore extra bytes everywhere, while the Token-2022
    bytes refuse them after the amount-carrying
    instructions (transfer, mint, approve, burn, in
    plain and checked forms) yet ignore them after the
    tag-only and authority instructions (revoke, freeze,
    set and clear mint authority, close), so the
    delegate follow-ups branch on the program while the
    freeze, rotation, clear, and close follow-ups land
    the same under both. Empty, unknown-tag, and
    truncated data are refused by both."""
    members = [addresses[role] for role in
               ("member_a", "member_b", "member_c")]
    a, b = members[0], members[1]
    multisig = addresses["multisig"]
    mint, src, dst = (addresses["mint"], addresses["src"],
                      addresses["dst"])
    close_acct = addresses["close_acct"]
    rent_destination = addresses["rent_destination"]
    delegate = addresses["delegate"]
    new_authority = addresses["new_authority"]
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    trailing_ok = not is_2022
    trailing_reason = (
        "a trailing byte after the instruction data"
        if is_2022 else None)
    state = {
        "supply": MULTISIG_DATA_SHAPES_SRC_AMOUNT
        + MULTISIG_DATA_SHAPES_DST_AMOUNT_BEFORE,
        "src_amount": MULTISIG_DATA_SHAPES_SRC_AMOUNT,
        "dst_amount": MULTISIG_DATA_SHAPES_DST_AMOUNT_BEFORE,
        "delegate": False, "delegated_amount": 0,
        "delegate_stale": False, "src_state": 1,
        "mint_authority": "multisig",
        "mint_authority_stale": False,
        "close_closed": False}
    rows = []

    def add(label, instruction, expect_ok, reason, signers,
            **updates):
        state.update(updates)
        rows.append((label, instruction, expect_ok, reason,
                     signers, dict(state)))

    def tc(amount):
        return multisig_transfer_instruction(
            src, mint, dst, multisig, [(a, True), (b, True)],
            amount, token_program_id)

    def plain(amount, authority=multisig,
              signer_accounts=None):
        if signer_accounts is None:
            signer_accounts = [(a, True), (b, True)]
        return multisig_plain_transfer_instruction(
            src, dst, authority, signer_accounts, amount,
            token_program_id)

    def mint_to(dest, amount, authority=multisig,
                signer_accounts=None, checked=False):
        if signer_accounts is None:
            signer_accounts = [(a, True), (b, True)]
        if checked:
            return multisig_mint_checked_instruction(
                mint, dest, authority, signer_accounts,
                amount, token_program_id)
        return multisig_mint_instruction(
            mint, dest, authority, signer_accounts, amount,
            token_program_id)

    def approve(amount, checked=False):
        if checked:
            return multisig_approve_checked_instruction(
                src, mint, delegate, multisig,
                [(a, True), (b, True)], amount,
                token_program_id)
        return multisig_approve_instruction(
            src, delegate, multisig, amount,
            token_program_id,
            signer_accounts=[(a, True), (b, True)],
            owner_signer=False)

    def burn(amount, checked=False):
        return multisig_burn_instruction(
            src, mint, multisig, [(a, True), (b, True)],
            amount, token_program_id, checked=checked)

    def freeze(thaw=False):
        return multisig_freeze_instruction(
            src, mint, multisig, [(a, True), (b, True)],
            token_program_id, thaw=thaw)

    def revoke():
        return multisig_revoke_instruction(
            src, multisig, token_program_id,
            signer_accounts=[(a, True), (b, True)],
            owner_signer=False)

    def close():
        return multisig_close_instruction(
            close_acct, rent_destination, multisig,
            [(a, True), (b, True)], token_program_id)

    def set_mint_authority(new):
        return multisig_set_authority_instruction(
            mint, multisig, [(a, True), (b, True)], 0, new,
            token_program_id)

    def reshaped(instruction, data):
        return with_instruction_data(instruction, data)

    def trailing(instruction, extra=b"\x00"):
        return reshaped(instruction,
                        instruction[2] + extra)

    two = ("member_a", "member_b")
    # Refused by both programs: no tag, an unknown tag,
    # or data truncated inside a field the instruction
    # needs. State never moves.
    add("empty-data-transfer-checked",
        reshaped(tc(1_000), b""), False,
        "the instruction data is empty", two)
    add("unknown-tag-99-transfer-checked",
        reshaped(tc(1_000), bytes([99])
                 + tc(1_000)[2][1:]), False,
        "tag 99 is not a token instruction", two)
    add("unknown-tag-255-transfer-checked",
        reshaped(tc(1_000), bytes([255])
                 + tc(1_000)[2][1:]), False,
        "tag 255 is not a token instruction", two)
    add("transfer-checked-tag-only",
        reshaped(tc(1_000), bytes([12])), False,
        "the amount and decimals bytes are missing", two)
    add("transfer-checked-truncated-amount",
        reshaped(tc(1_000), tc(1_000)[2][:5]), False,
        "the amount is truncated to four bytes", two)
    add("transfer-checked-missing-decimals",
        reshaped(tc(1_000), tc(1_000)[2][:-1]), False,
        "the decimals byte is missing", two)
    add("transfer-plain-truncated-amount",
        reshaped(plain(1_000), plain(1_000)[2][:5]), False,
        "the amount is truncated to four bytes", two)
    add("mint-to-truncated-amount",
        reshaped(mint_to(dst, 1_000),
                 mint_to(dst, 1_000)[2][:5]), False,
        "the amount is truncated to four bytes", two)
    add("approve-truncated-amount",
        reshaped(approve(1_000), approve(1_000)[2][:5]),
        False, "the amount is truncated to four bytes", two)
    add("approve-checked-missing-decimals",
        reshaped(approve(1_000, checked=True),
                 approve(1_000, checked=True)[2][:-1]),
        False, "the decimals byte is missing", two)
    add("burn-truncated-amount",
        reshaped(burn(1_000), burn(1_000)[2][:5]), False,
        "the amount is truncated to four bytes", two)
    add("set-authority-truncated-new-authority",
        reshaped(set_mint_authority(new_authority),
                 set_mint_authority(new_authority)[2][:13]),
        False, "the new authority pubkey is truncated",
        two)
    add("set-authority-invalid-type",
        reshaped(set_mint_authority(None),
                 bytes([6, 99, 0])), False,
        "authority type 99 does not exist", two)
    add("set-authority-invalid-coption-tag",
        reshaped(set_mint_authority(new_authority),
                 bytes([6, 0, 2]) + new_authority), False,
        "the COption tag is 2, neither none nor some",
        two)
    add("freeze-empty-data", reshaped(freeze(), b""),
        False, "the instruction data is empty", two)
    add("revoke-empty-data", reshaped(revoke(), b""),
        False, "the instruction data is empty", two)
    add("close-empty-data", reshaped(close(), b""),
        False, "the instruction data is empty", two)
    # Trailing bytes after exact data. Modeled: SPL
    # executes, Token-2022 refuses; the state updates
    # below apply only where trailing_ok.
    def trail(label, instruction, signers, **updates):
        add(label, trailing(instruction), trailing_ok,
            trailing_reason, signers,
            **(updates if trailing_ok else {}))

    trail("transfer-checked-trailing-byte", tc(1_000), two,
          src_amount=state["src_amount"] - 1_000,
          dst_amount=state["dst_amount"] + 1_000)
    add("transfer-checked-trailing-32-bytes",
        trailing(tc(2_000), bytes(32)), trailing_ok,
        trailing_reason, two,
        **({"src_amount": state["src_amount"] - 2_000,
            "dst_amount": state["dst_amount"] + 2_000}
           if trailing_ok else {}))
    trail("transfer-plain-trailing-byte", plain(4_000), two,
          src_amount=state["src_amount"] - 4_000,
          dst_amount=state["dst_amount"] + 4_000)
    trail("mint-to-trailing-byte", mint_to(dst, 5_000), two,
          supply=state["supply"] + 5_000,
          dst_amount=state["dst_amount"] + 5_000)
    trail("mint-to-checked-trailing-byte",
          mint_to(src, 6_000, checked=True), two,
          supply=state["supply"] + 6_000,
          src_amount=state["src_amount"] + 6_000)
    trail("approve-trailing-byte",
          approve(MULTISIG_DATA_SHAPES_APPROVED_AMOUNT), two,
          delegate=True,
          delegated_amount=
          MULTISIG_DATA_SHAPES_APPROVED_AMOUNT)
    trail("approve-checked-trailing-byte",
          approve(MULTISIG_DATA_SHAPES_OVERWRITE_AMOUNT,
                  checked=True), two,
          delegate=True,
          delegated_amount=
          MULTISIG_DATA_SHAPES_OVERWRITE_AMOUNT)
    # Follow-up: the delegate the trailing approves left
    # (or did not) spends in exact form.
    add("delegate-transfer-after-trailing-approves",
        plain(MULTISIG_DATA_SHAPES_DELEGATE_SPENT,
              authority=delegate,
              signer_accounts=[(delegate, True)]),
        trailing_ok,
        None if trailing_ok else
        "no delegate was ever approved: both trailing "
        "approves were refused",
        ("delegate",),
        **({"src_amount": state["src_amount"]
            - MULTISIG_DATA_SHAPES_DELEGATE_SPENT,
            "dst_amount": state["dst_amount"]
            + MULTISIG_DATA_SHAPES_DELEGATE_SPENT,
            "delegated_amount": state["delegated_amount"]
            - MULTISIG_DATA_SHAPES_DELEGATE_SPENT}
           if trailing_ok else {}))
    # Tag-only trailing bytes are ignored by both
    # programs: the revoke executes (clearing the
    # delegate the SPL trailing approves left, a no-op
    # under Token-2022 where none was approved).
    add("revoke-trailing-byte", trailing(revoke()), True,
        None, two,
        **({} if is_2022 else
           {"delegate": False, "delegated_amount": 0,
            "delegate_stale": True}))
    add("delegate-transfer-after-trailing-revoke",
        plain(1, authority=delegate,
              signer_accounts=[(delegate, True)]),
        False,
        "the trailing revoke cleared the delegate"
        if trailing_ok else
        "no delegate was ever approved",
        ("delegate",))
    add("freeze-trailing-byte", trailing(freeze()), True,
        None, two, src_state=2)
    add("thaw-after-trailing-freeze", freeze(thaw=True),
        True, None, two, src_state=1)
    trail("burn-trailing-byte", burn(3_000), two,
          supply=state["supply"] - 3_000,
          src_amount=state["src_amount"] - 3_000)
    trail("burn-checked-trailing-byte",
          burn(7_000, checked=True), two,
          supply=state["supply"] - 7_000,
          src_amount=state["src_amount"] - 7_000)
    # SetAuthority trailing bytes are likewise ignored
    # by both programs, rotation and clear alike; the
    # SPL bytes leave the cleared authority's pubkey in
    # the mint slot, the Token-2022 bytes zero it.
    add("set-mint-authority-trailing-byte",
        trailing(set_mint_authority(new_authority)), True,
        None, two, mint_authority="new_authority")
    add("mint-by-former-multisig-after-trailing-rotation",
        mint_to(src, 111), False,
        "the trailing rotation moved the mint authority",
        two)
    add("mint-by-new-authority-after-trailing-rotation",
        multisig_mint_instruction(
            mint, src, new_authority, [], 222,
            token_program_id, authority_signer=True),
        True, None, ("new_authority",),
        supply=state["supply"] + 222,
        src_amount=state["src_amount"] + 222)
    add("clear-mint-authority-trailing-byte",
        trailing(multisig_set_authority_instruction(
            mint, new_authority, [], 0, None,
            token_program_id, authority_signer=True)),
        True, None, ("new_authority",),
        mint_authority=None,
        mint_authority_stale=not is_2022)
    add("mint-after-trailing-clear",
        multisig_mint_instruction(
            mint, src, new_authority, [], 333,
            token_program_id, authority_signer=True),
        False,
        "the trailing clear removed the mint authority",
        ("new_authority",))
    add("close-trailing-byte", trailing(close()), True,
        None, two, close_closed=True)
    add("close-after-trailing-close", close(), False,
        "the trailing close already closed the account",
        two)
    return rows


def _multisig_data_shapes_leg(
        url, payer,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Instruction-data shapes under a 2-of-3 multisig
    on the validator.

    Setup creates the multisig, an extension-free mint
    naming it as mint and freeze authority, its
    multisig-owned source funded at threshold, the
    holder's destination with a pre-existing balance,
    and an empty multisig-owned close account; the rent
    destination starts nonexistent. The
    multisig_data_shapes_cases sequence then runs as
    signed transactions with the validator payer as fee
    payer only; bytes and lamports of every watched
    account are read back after every case and compared
    to the exact modeled state. Run for both pinned
    token programs. Mints carrying extensions are not
    exercised; not an audit."""
    token_key = chain.b58decode(token_program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    suffix = "-2022" if is_2022 else ""

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-data-shapes{suffix}-{name}"
            .encode()).digest())

    member_kps = {role: throwaway(role.replace("_", "-"))
                  for role in ("member_a", "member_b",
                               "member_c")}
    holder = throwaway("holder")
    delegate = throwaway("delegate")
    new_authority = throwaway("new-authority")
    rent_destination = throwaway("rent-destination")
    account_kps = {
        role: throwaway(role.replace("_", "-"))
        for role in ("multisig", "mint", "src", "dst",
                     "close_acct")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"multisig": MULTISIG_LEN,
              "mint": behavior.MINT_LEN,
              "src": behavior.ACCOUNT_LEN,
              "dst": behavior.ACCOUNT_LEN,
              "close_acct": behavior.ACCOUNT_LEN}
    rents = {}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        rents[role] = rent
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, spaces[role])
            + token_key)])
    multisig = account_kps["multisig"].pubkey
    mint = account_kps["mint"].pubkey
    src = account_kps["src"].pubkey
    dst = account_kps["dst"].pubkey
    close_acct = account_kps["close_acct"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    send_step("initialize-multisig", [payer], [
        initialize_multisig_instruction(
            multisig, members, MULTISIG_M,
            token_program_id)])
    send_step("initialize-mint", [payer], [
        initialize_mint2_instruction(
            mint, behavior.DECIMALS, multisig, multisig,
            token_program_id)])
    for step, account, owner in (
            ("initialize-src", src, multisig),
            ("initialize-dst", dst, holder.pubkey),
            ("initialize-close-acct", close_acct, multisig)):
        send_step(step, [payer], [
            initialize_account3_instruction(
                account, mint, owner, token_program_id)])
    threshold = [(members[0], True), (members[1], True)]
    for step, dest, amount in (
            ("mint-src-amount", src,
             MULTISIG_DATA_SHAPES_SRC_AMOUNT),
            ("mint-dst-amount", dst,
             MULTISIG_DATA_SHAPES_DST_AMOUNT_BEFORE)):
        send_step(
            step,
            [payer, member_kps["member_a"],
             member_kps["member_b"]],
            [multisig_mint_instruction(
                mint, dest, multisig, threshold, amount,
                token_program_id)])

    def modeled_state(model):
        mint_authority = {
            None: None, "multisig": multisig,
            "new_authority": new_authority.pubkey}[
                model["mint_authority"]]
        mint_bytes = behavior.encode_mint({
            "initialized": True,
            "decimals": behavior.DECIMALS,
            "supply": model["supply"],
            "mint_authority": mint_authority,
            "freeze_authority": multisig})
        if model["mint_authority_stale"]:
            mint_bytes = (mint_bytes[:4]
                          + new_authority.pubkey
                          + mint_bytes[36:])
        return {
            "multisig": multisig_bytes(MULTISIG_M, members),
            "mint": mint_bytes,
            "src": behavior.encode_account({
                "initialized": True, "mint": mint,
                "owner": multisig,
                "amount": model["src_amount"],
                "delegate": delegate.pubkey
                    if model["delegate"] else None,
                "delegate_stale": delegate.pubkey
                    if model["delegate_stale"] else None,
                "state": model["src_state"],
                "is_native": None,
                "delegated_amount":
                    model["delegated_amount"],
                "close_authority": None}),
            "dst": behavior.encode_account({
                "initialized": True, "mint": mint,
                "owner": holder.pubkey,
                "amount": model["dst_amount"],
                "delegate": None, "state": 1,
                "is_native": None, "delegated_amount": 0,
                "close_authority": None}),
            "close_acct": None if model["close_closed"]
                else behavior.encode_account({
                    "initialized": True, "mint": mint,
                    "owner": multisig, "amount": 0,
                    "delegate": None, "state": 1,
                    "is_native": None,
                    "delegated_amount": 0,
                    "close_authority": None}),
            "rent_destination":
                b"" if model["close_closed"] else None,
        }

    def modeled_lamports(model):
        return {
            "multisig": rents["multisig"],
            "mint": rents["mint"],
            "src": rents["src"],
            "dst": rents["dst"],
            "close_acct": 0 if model["close_closed"]
                else rents["close_acct"],
            "rent_destination": rents["close_acct"]
                if model["close_closed"] else 0,
        }

    watched = {"multisig": multisig, "mint": mint,
               "src": src, "dst": dst,
               "close_acct": close_acct,
               "rent_destination": rent_destination.pubkey}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    addresses = {
        **watched, "holder": holder.pubkey,
        "delegate": delegate.pubkey,
        "new_authority": new_authority.pubkey,
        **{role: kp.pubkey
           for role, kp in member_kps.items()}}
    signer_kps = {**member_kps, "holder": holder,
                  "delegate": delegate,
                  "new_authority": new_authority}
    previous = snapshot()
    pre_model = {
        "supply": MULTISIG_DATA_SHAPES_SRC_AMOUNT
        + MULTISIG_DATA_SHAPES_DST_AMOUNT_BEFORE,
        "src_amount": MULTISIG_DATA_SHAPES_SRC_AMOUNT,
        "dst_amount": MULTISIG_DATA_SHAPES_DST_AMOUNT_BEFORE,
        "delegate": False, "delegated_amount": 0,
        "delegate_stale": False, "src_state": 1,
        "mint_authority": "multisig",
        "mint_authority_stale": False,
        "close_closed": False}
    pre_state_match = all(
        previous[role]
        == (modeled_lamports(pre_model)[role],
            modeled_state(pre_model)[role])
        for role in watched)
    rows = []
    final_model = pre_model
    for label, instruction, expect_ok, reason, signers, \
            model in multisig_data_shapes_cases(
                addresses, token_program_id):
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        expected_lamports = modeled_lamports(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "data_len": len(instruction[2]),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == expected_lamports[role]
                for role in watched),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
        final_model = model
    final = previous
    leg = {
        "note": "pinned "
                + ("Token-2022" if is_2022 else "SPL Token")
                + " bytes preloaded at its canonical id, "
                "as in the token legs; instruction-data "
                "shapes under a 2-of-3 multisig that is "
                "mint and freeze authority and source "
                "owner. Empty data, unknown tags 99 and "
                "255, truncated amounts, a missing "
                "decimals byte, a truncated new-authority "
                "pubkey, an invalid authority type, and "
                "an invalid COption tag are refused with "
                "every watched account unchanged. "
                + ("A trailing byte after exact data is "
                   "refused on the amount-carrying "
                   "instructions (transfer checked and "
                   "plain, mint and mint checked, approve "
                   "and approve checked, burn and burn "
                   "checked), so no delegate is ever "
                   "approved and the balances never move "
                   "by a trailing form, but it is ignored "
                   "after the tag-only and authority "
                   "instructions (revoke, freeze, set and "
                   "clear mint authority, close), so the "
                   "account freezes and thaws, the mint "
                   "authority rotates and clears, and "
                   "the close account closes; the SPL "
                   "Token bytes ignore trailing bytes on "
                   "every sampled instruction. "
                   if is_2022 else
                   "A trailing byte after exact data is "
                   "ignored on every sampled instruction "
                   "(transfer checked and plain, including "
                   "32 trailing bytes, mint and mint "
                   "checked, approve and approve checked, "
                   "revoke, freeze, burn and burn "
                   "checked, set and clear mint "
                   "authority, close), so the delegate "
                   "spends and is revoked, the account "
                   "freezes and thaws, the mint authority "
                   "rotates and clears, and the close "
                   "account closes; the Token-2022 bytes "
                   "refuse trailing bytes after the "
                   "amount-carrying instructions but "
                   "ignore them after the tag-only and "
                   "authority ones. ")
                + "Exact bytes and lamports are compared "
                "after every case, and both programs end "
                "with the mint authority cleared, the "
                "close account closed, and its rent at "
                "the destination. The fee payer is a "
                "separate key. Mints carrying extensions "
                "are not exercised; not an audit",
        "token_program_id": token_program_id,
        "multisig_len": MULTISIG_LEN,
        "members": [chain.b58encode(m) for m in members],
        "multisig_account": chain.b58encode(multisig),
        "mint": chain.b58encode(mint),
        "src_owner": chain.b58encode(multisig),
        "dst_owner": chain.b58encode(holder.pubkey),
        "delegate_account": chain.b58encode(delegate.pubkey),
        "new_authority":
            chain.b58encode(new_authority.pubkey),
        "src_amount_before": MULTISIG_DATA_SHAPES_SRC_AMOUNT,
        "dst_amount_before":
            MULTISIG_DATA_SHAPES_DST_AMOUNT_BEFORE,
        "approved_amount":
            MULTISIG_DATA_SHAPES_APPROVED_AMOUNT,
        "overwrite_amount":
            MULTISIG_DATA_SHAPES_OVERWRITE_AMOUNT,
        "delegate_spent": MULTISIG_DATA_SHAPES_DELEGATE_SPENT,
        "supply_after": final_model["supply"],
        "src_amount_after": final_model["src_amount"],
        "dst_amount_after": final_model["dst_amount"],
        "mint_authority_after": None,
        "close_closed": final_model["close_closed"],
        "rent_destination_lamports_delta":
            final["rent_destination"][0],
        "close_lamports_before_close": rents["close_acct"],
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "bytes_match": {
            role: final[role][1]
            == modeled_state(final_model)[role]
            for role in watched},
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "mint_decoded": behavior.decode_mint(
            final["mint"][1]),
        "src_decoded": behavior.decode_account(
            final["src"][1]),
        "dst_decoded": behavior.decode_account(
            final["dst"][1]),
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["actual_ok"])
        and all(leg["bytes_match"].values()))
    return leg


# --- pinned Token-2022 extension multisig leg -------------------
# The first leg whose mint carries extensions beyond the
# MintCloseAuthority sample in the token_2022 leg, and the
# first where extension authorities are a multisig: one
# 2-of-3 multisig is the mint's transfer-fee config
# authority, withdraw-withheld authority, and permanent
# delegate. Layouts and instruction shapes are the SPL
# Token-2022 interface's (checked against its docs/source,
# not guessed): extension types TransferFeeConfig 1 (108
# bytes: two OptionalNonZeroPubkey authorities, withheld
# u64, older and newer TransferFee of epoch u64, maximum
# fee u64, basis points u16), TransferFeeAmount 2 (withheld
# u64), ImmutableOwner 7 (empty), PermanentDelegate 12 (the
# delegate pubkey); InitializeTransferFeeConfig is data
# [26, 0] plus the two authority COptions, basis points
# u16, and maximum fee u64, the mint alone writable;
# WithdrawWithheldTokensFromAccounts is data [26, 3, n]
# with accounts mint, destination, authority, the multisig
# signer accounts, then the n source accounts;
# InitializePermanentDelegate is data [35] plus the
# delegate, the mint alone writable. Extensions initialize
# before InitializeMint2, and re-initializing either after
# is refused. The fee is min(ceil(amount * bps / 10000),
# maximum fee), withheld in the destination's
# TransferFeeAmount tail, not deducted from the source
# beyond the transfer amount; plain Transfer is refused on
# a fee mint because it names no mint to charge against.
# Token accounts for the mint are 178 bytes (165 base, type
# byte, the TransferFeeAmount TLV); the ATA the Associated
# Token program creates for the same mint carries the
# ImmutableOwner TLV as well. Exact bytes and lamports of
# every watched account are compared after every case,
# refusals included. SetTransferFee, harvesting to the
# mint, withdrawing from the mint, rotating either
# extension authority, and other extensions are not
# exercised.
EXT_FEE_BASIS_POINTS = 250
EXT_FEE_MAXIMUM = 4_000
EXT_MINT_LEN = 314
EXT_ACCOUNT_LEN = 178
EXT_ATA_LEN = 182
EXT_SRC_AMOUNT = 1_000_000
EXT_DST_AMOUNT_BEFORE = 7
EXT_FIRST_TRANSFER = 200_000
EXT_FIRST_FEE = 4_000
EXT_SECOND_TRANSFER = 100_000
EXT_SECOND_FEE = 2_500
EXT_DELEGATE_TRANSFER = 50_000
EXT_DELEGATE_FEE = 1_250
EXT_DELEGATE_BURN = 10_000
EXT_ATA_TRANSFER = 40_000
EXT_ATA_FEE = 1_000


def extension_fee(amount):
    """Withheld fee for a transfer amount. Pure."""
    return min(
        -(-amount * EXT_FEE_BASIS_POINTS // 10_000),
        EXT_FEE_MAXIMUM)


def initialize_transfer_fee_config_instruction(
        mint, config_authority, withdraw_authority):
    """InitializeTransferFeeConfig instruction tuple. Pure.
    Data [26, 0] plus both authority COptions (one-byte
    tags), the basis points, and the maximum fee; the
    mint alone, writable."""
    def coption(pubkey):
        return b"\x00" if pubkey is None else b"\x01" + pubkey

    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True)],
            bytes([26, 0]) + coption(config_authority)
            + coption(withdraw_authority)
            + struct.pack("<HQ", EXT_FEE_BASIS_POINTS,
                          EXT_FEE_MAXIMUM))


def initialize_permanent_delegate_instruction(mint, delegate):
    """InitializePermanentDelegate instruction tuple. Pure.
    Data [35] plus the delegate pubkey (not a COption);
    the mint alone, writable."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True)],
            bytes([35]) + delegate)


def withdraw_withheld_instruction(
        mint, destination, authority, sources,
        signer_accounts, authority_signer=False):
    """WithdrawWithheldTokensFromAccounts tuple. Pure.
    Data [26, 3, n]; accounts are the mint, the fee
    destination, the withdraw authority, the multisig
    signer accounts, then the n source accounts writable.
    authority_signer is the single-key form."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, False), (destination, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts]
            + [(source, False, True) for source in sources],
            bytes([26, 3, len(sources)]))


def extension_transfer_checked_instruction(
        src, mint, dst, authority, signer_accounts, amount,
        authority_signer=False):
    """TransferChecked tuple for the extension mint. Pure.
    authority_signer is the single-key owner form; the
    multisig form lists the authority unsigned and the
    member accounts after it."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(src, False, True), (mint, False, False),
             (dst, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([12]) + struct.pack("<Q", amount)
            + bytes([behavior.DECIMALS]))


def extension_mint_bytes(mint_authority, multisig, supply,
                         epoch):
    """Exact modeled bytes of the extension mint. Pure.
    The 82-byte base mint, padding to 165, account type 1,
    the TransferFeeConfig TLV (both authorities the
    multisig, nothing withheld on the mint itself, older
    and newer fees both stamped with the initialization
    epoch), then the PermanentDelegate TLV, in the order
    the leg initializes them."""
    fee = struct.pack("<QQH", epoch, EXT_FEE_MAXIMUM,
                      EXT_FEE_BASIS_POINTS)
    return (behavior.encode_mint({
                "initialized": True,
                "decimals": behavior.DECIMALS,
                "supply": supply,
                "mint_authority": mint_authority,
                "freeze_authority": None})
            + bytes(behavior.ACCOUNT_LEN - behavior.MINT_LEN)
            + bytes([1])
            + struct.pack("<HH", 1, 108)
            + multisig + multisig + struct.pack("<Q", 0)
            + fee + fee
            + struct.pack("<HH", 12, 32) + multisig)


def extension_account_bytes(mint, owner, amount, withheld,
                            state=1):
    """Exact modeled bytes of a plain token account for
    the extension mint. Pure: the 165-byte base account,
    account type 2, and the TransferFeeAmount TLV. state
    is the base account state (1 initialized, 2 frozen);
    the default-state leg's new accounts start frozen."""
    return (behavior.encode_account({
                "initialized": True, "mint": mint,
                "owner": owner, "amount": amount,
                "delegate": None, "state": state,
                "is_native": None, "delegated_amount": 0,
                "close_authority": None})
            + bytes([2]) + struct.pack("<HH", 2, 8)
            + struct.pack("<Q", withheld))


def extension_ata_bytes(mint, owner, amount, withheld,
                        state=1):
    """Exact modeled bytes of the ATA for the extension
    mint. Pure: the 165-byte base account, account type
    2, the ImmutableOwner TLV the Associated Token
    program initializes first, then the TransferFeeAmount
    TLV the mint requires. state is the base account
    state, as in extension_account_bytes."""
    return (behavior.encode_account({
                "initialized": True, "mint": mint,
                "owner": owner, "amount": amount,
                "delegate": None, "state": state,
                "is_native": None, "delegated_amount": 0,
                "close_authority": None})
            + bytes([2]) + struct.pack("<HH", 7, 0)
            + struct.pack("<HH", 2, 8)
            + struct.pack("<Q", withheld))


def multisig_extension_cases(addresses):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. addresses carries member_a..c,
    mallory, holder, payer, ata_owner, multisig, mint,
    src, dst, fee_dst, and ata. The multisig is already
    initialized 2-of-3 and is the fee config authority,
    withdraw authority, and permanent delegate; the
    holder owns the funded source. Model is the exact
    state after the case: supply, source/destination/
    fee-destination amounts, the destination's withheld
    fee, and whether the ATA exists with its amount and
    withheld fee. Each refusal differs from a succeeding
    instruction in one respect -- threshold, repetition,
    signer set, authority account, instruction form, or
    the extension already being initialized."""
    members = [addresses[role] for role in
               ("member_a", "member_b", "member_c")]
    a, b, c = members
    multisig, mint = addresses["multisig"], addresses["mint"]
    src, dst = addresses["src"], addresses["dst"]
    fee_dst, ata = addresses["fee_dst"], addresses["ata"]
    holder, mallory = addresses["holder"], addresses["mallory"]
    token_key = chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    before = {"supply": EXT_SRC_AMOUNT + EXT_DST_AMOUNT_BEFORE,
              "src_amount": EXT_SRC_AMOUNT,
              "dst_amount": EXT_DST_AMOUNT_BEFORE,
              "dst_withheld": 0, "fee_dst_amount": 0,
              "ata_exists": False, "ata_amount": 0,
              "ata_withheld": 0}
    after_first = {
        **before,
        "src_amount": EXT_SRC_AMOUNT - EXT_FIRST_TRANSFER,
        "dst_amount": EXT_DST_AMOUNT_BEFORE
                      + EXT_FIRST_TRANSFER - EXT_FIRST_FEE,
        "dst_withheld": EXT_FIRST_FEE}
    after_second = {
        **after_first,
        "src_amount": after_first["src_amount"]
                      - EXT_SECOND_TRANSFER,
        "dst_amount": after_first["dst_amount"]
                      + EXT_SECOND_TRANSFER - EXT_SECOND_FEE,
        "dst_withheld": EXT_FIRST_FEE + EXT_SECOND_FEE}
    after_withdraw = {
        **after_second, "dst_withheld": 0,
        "fee_dst_amount": EXT_FIRST_FEE + EXT_SECOND_FEE}
    after_delegate_transfer = {
        **after_withdraw,
        "src_amount": after_withdraw["src_amount"]
                      - EXT_DELEGATE_TRANSFER,
        "dst_amount": after_withdraw["dst_amount"]
                      + EXT_DELEGATE_TRANSFER - EXT_DELEGATE_FEE,
        "dst_withheld": EXT_DELEGATE_FEE}
    after_delegate_burn = {
        **after_delegate_transfer,
        "supply": after_delegate_transfer["supply"]
                  - EXT_DELEGATE_BURN,
        "dst_amount": after_delegate_transfer["dst_amount"]
                      - EXT_DELEGATE_BURN}
    after_ata = {**after_delegate_burn, "ata_exists": True}
    after_ata_transfer = {
        **after_ata,
        "src_amount": after_ata["src_amount"]
                      - EXT_ATA_TRANSFER,
        "ata_amount": EXT_ATA_TRANSFER - EXT_ATA_FEE,
        "ata_withheld": EXT_ATA_FEE}

    def withdraw(authority, signer_accounts,
                 authority_signer=False):
        return withdraw_withheld_instruction(
            mint, fee_dst, authority, [dst], signer_accounts,
            authority_signer)

    def delegate_transfer(signer_accounts):
        return extension_transfer_checked_instruction(
            src, mint, dst, multisig, signer_accounts,
            EXT_DELEGATE_TRANSFER)

    def create_ata():
        return (chain.b58decode(ATA_PROGRAM_ID),
                [(addresses["payer"], True, True),
                 (ata, False, True),
                 (addresses["ata_owner"], False, False),
                 (mint, False, False),
                 (system_key, False, False),
                 (token_key, False, False)],
                b"\x00")

    return [
        ("reinitialize-transfer-fee-config",
         initialize_transfer_fee_config_instruction(
             mint, multisig, multisig),
         False, "the fee config cannot be initialized "
                "after the mint", (), before),
        ("reinitialize-permanent-delegate",
         initialize_permanent_delegate_instruction(
             mint, multisig),
         False, "the permanent delegate cannot be "
                "initialized after the mint", (), before),
        ("plain-transfer-fee-mint",
         (token_key,
          [(src, False, True), (dst, False, True),
           (holder, True, False)],
          bytes([3]) + struct.pack("<Q", EXT_SECOND_TRANSFER)),
         False, "plain Transfer names no mint, so the fee "
                "cannot be charged", ("holder",), before),
        ("transfer-checked-capped-fee",
         extension_transfer_checked_instruction(
             src, mint, dst, holder, [], EXT_FIRST_TRANSFER,
             authority_signer=True),
         True, None, ("holder",), after_first),
        ("transfer-checked-bps-fee",
         extension_transfer_checked_instruction(
             src, mint, dst, holder, [], EXT_SECOND_TRANSFER,
             authority_signer=True),
         True, None, ("holder",), after_second),
        ("withdraw-one-member",
         withdraw(multisig, [(a, True)]),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), after_second),
        ("withdraw-duplicate-member",
         withdraw(multisig, [(a, True), (a, True)]),
         False, "one member listed twice is still one "
                "distinct member", ("member_a",), after_second),
        ("withdraw-member-and-nonmember",
         withdraw(multisig, [(a, True), (mallory, True)]),
         False, "a nonmember signature does not count "
                "toward the threshold",
         ("member_a", "mallory"), after_second),
        ("withdraw-wrong-authority",
         withdraw(mallory, [], authority_signer=True),
         False, "the signer is not the withdraw-withheld "
                "authority", ("mallory",), after_second),
        ("withdraw-two-members",
         withdraw(multisig, [(a, True), (b, True)]),
         True, None, ("member_a", "member_b"),
         after_withdraw),
        ("permanent-delegate-transfer-one-member",
         delegate_transfer([(a, True)]),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), after_withdraw),
        ("permanent-delegate-transfer-duplicate-member",
         delegate_transfer([(a, True), (a, True)]),
         False, "one member listed twice is still one "
                "distinct member",
         ("member_a",), after_withdraw),
        ("permanent-delegate-transfer-member-and-nonmember",
         delegate_transfer([(a, True), (mallory, True)]),
         False, "a nonmember signature does not count "
                "toward the threshold",
         ("member_a", "mallory"), after_withdraw),
        ("permanent-delegate-transfer-two-members",
         delegate_transfer([(b, True), (c, True)]),
         True, None, ("member_b", "member_c"),
         after_delegate_transfer),
        ("permanent-delegate-burn-one-member",
         multisig_burn_instruction(
             dst, mint, multisig, [(a, True)],
             EXT_DELEGATE_BURN, behavior.TOKEN_2022_PROGRAM_ID,
             checked=True),
         False, "one member is below the 2-of-3 threshold",
         ("member_a",), after_delegate_transfer),
        ("permanent-delegate-burn-two-members",
         multisig_burn_instruction(
             dst, mint, multisig, [(a, True), (c, True)],
             EXT_DELEGATE_BURN, behavior.TOKEN_2022_PROGRAM_ID,
             checked=True),
         True, None, ("member_a", "member_c"),
         after_delegate_burn),
        ("create-ata-extension-mint", create_ata(),
         True, None, (), after_ata),
        ("transfer-checked-to-ata",
         extension_transfer_checked_instruction(
             src, mint, ata, holder, [], EXT_ATA_TRANSFER,
             authority_signer=True),
         True, None, ("holder",), after_ata_transfer),
        ("create-ata-extension-mint-again", create_ata(),
         False, "the ATA already exists", (),
         after_ata_transfer),
    ]


def _multisig_extension_leg(url, payer):
    """Token-2022 extensions under a 2-of-3 multisig.

    Setup creates and initializes the multisig, creates
    the 314-byte mint, initializes TransferFeeConfig and
    PermanentDelegate naming the multisig before
    InitializeMint2 (the validator payer is mint
    authority, no freeze authority), creates 178-byte
    source, destination, and fee-destination accounts,
    and funds the source and destination. The
    multisig_extension_cases sequence then runs as signed
    transactions with the validator payer as fee payer;
    bytes and lamports of the multisig, mint, source,
    destination, fee destination, and ATA are read back
    after every case and compared to the exact modeled
    state, refusals included. The fee fields are stamped
    with the epoch read before the mint initializes, so
    the mint byte comparison stays exact on either
    backend. Genesis preload of the pinned Token-2022
    bytes, as in the other legs; not an audit."""
    token_key = chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID)
    system_key = chain.b58decode(SYSTEM_PROGRAM)

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-extension-{name}".encode()
        ).digest())

    member_kps = {role: throwaway(role.replace("_", "-"))
                  for role in ("member_a", "member_b",
                               "member_c")}
    holder = throwaway("holder")
    dst_owner = throwaway("destination-owner")
    ata_owner = throwaway("ata-owner")
    mallory = throwaway("mallory")
    account_kps = {
        role: throwaway(role.replace("_", "-"))
        for role in ("multisig", "mint", "src", "dst",
                     "fee_dst")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"multisig": MULTISIG_LEN, "mint": EXT_MINT_LEN,
              "src": EXT_ACCOUNT_LEN, "dst": EXT_ACCOUNT_LEN,
              "fee_dst": EXT_ACCOUNT_LEN}
    rents = {}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        rents[role] = rent
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, spaces[role])
            + token_key)])
    multisig = account_kps["multisig"].pubkey
    mint = account_kps["mint"].pubkey
    src = account_kps["src"].pubkey
    dst = account_kps["dst"].pubkey
    fee_dst = account_kps["fee_dst"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    send_step("initialize-multisig", [payer], [
        initialize_multisig_instruction(
            multisig, members, MULTISIG_M,
            behavior.TOKEN_2022_PROGRAM_ID)])
    epoch = _rpc(url, "getEpochInfo", [])["epoch"]
    send_step("initialize-transfer-fee-config", [payer], [
        initialize_transfer_fee_config_instruction(
            mint, multisig, multisig)])
    send_step("initialize-permanent-delegate", [payer], [
        initialize_permanent_delegate_instruction(
            mint, multisig)])
    send_step("initialize-mint", [payer], [
        initialize_mint2_instruction(
            mint, behavior.DECIMALS, payer.pubkey, None,
            behavior.TOKEN_2022_PROGRAM_ID)])
    for step, account, owner in (
            ("initialize-src", src, holder.pubkey),
            ("initialize-dst", dst, dst_owner.pubkey),
            ("initialize-fee-dst", fee_dst, multisig)):
        send_step(step, [payer], [
            initialize_account3_instruction(
                account, mint, owner,
                behavior.TOKEN_2022_PROGRAM_ID)])
    for step, dest, amount in (
            ("mint-src-amount", src, EXT_SRC_AMOUNT),
            ("mint-dst-amount", dst, EXT_DST_AMOUNT_BEFORE)):
        send_step(step, [payer], [(
            token_key,
            [(mint, False, True), (dest, False, True),
             (payer.pubkey, True, False)],
            bytes([7]) + struct.pack("<Q", amount))])
    ata, ata_bump = ata_address(
        ata_owner.pubkey, mint, behavior.TOKEN_2022_PROGRAM_ID)
    ata_rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [EXT_ATA_LEN])

    def modeled_state(model):
        return {
            "multisig": multisig_bytes(MULTISIG_M, members),
            "mint": extension_mint_bytes(
                payer.pubkey, multisig, model["supply"],
                epoch),
            "src": extension_account_bytes(
                mint, holder.pubkey, model["src_amount"], 0),
            "dst": extension_account_bytes(
                mint, dst_owner.pubkey, model["dst_amount"],
                model["dst_withheld"]),
            "fee_dst": extension_account_bytes(
                mint, multisig, model["fee_dst_amount"], 0),
            "ata": extension_ata_bytes(
                mint, ata_owner.pubkey, model["ata_amount"],
                model["ata_withheld"])
                if model["ata_exists"] else None,
        }

    def modeled_lamports(model):
        return {**rents,
                "ata": ata_rent if model["ata_exists"] else 0}

    watched = {"multisig": multisig, "mint": mint, "src": src,
               "dst": dst, "fee_dst": fee_dst, "ata": ata}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    addresses = {
        **watched, "holder": holder.pubkey,
        "mallory": mallory.pubkey, "payer": payer.pubkey,
        "ata_owner": ata_owner.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    signer_kps = {**member_kps, "holder": holder,
                  "mallory": mallory}
    previous = snapshot()
    pre_model = {"supply": EXT_SRC_AMOUNT
                           + EXT_DST_AMOUNT_BEFORE,
                 "src_amount": EXT_SRC_AMOUNT,
                 "dst_amount": EXT_DST_AMOUNT_BEFORE,
                 "dst_withheld": 0, "fee_dst_amount": 0,
                 "ata_exists": False, "ata_amount": 0,
                 "ata_withheld": 0}
    pre_state_match = all(
        previous[role]
        == (modeled_lamports(pre_model)[role],
            modeled_state(pre_model)[role])
        for role in watched)
    rows = []
    final_model = pre_model
    for label, instruction, expect_ok, reason, signers, \
            model in multisig_extension_cases(addresses):
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        expected_lamports = modeled_lamports(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == expected_lamports[role]
                for role in watched),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
        final_model = model
    final = previous
    leg = {
        "note": "pinned Token-2022 bytes preloaded at its "
                "canonical id, as in the token legs; one "
                "2-of-3 multisig is the mint's transfer-fee "
                "config authority, withdraw-withheld "
                "authority, and permanent delegate. "
                "TransferChecked withholds the fee in the "
                "destination (the maximum fee caps the "
                "first transfer, the basis points price "
                "the second), plain Transfer is refused, "
                "withdrawing the withheld fee needs two "
                "distinct members, and the permanent "
                "delegate transfers and burns out of "
                "accounts it does not own only at "
                "threshold, the burn leaving the withheld "
                "fee in place. The ATA created for the "
                "extension mint carries TransferFeeAmount "
                "and ImmutableOwner tails modeled byte "
                "for byte and withholds on transfer into "
                "it. Exact bytes and lamports are "
                "compared after every case. SetTransferFee, "
                "harvesting, withdrawing from the mint, "
                "rotating either extension authority, and "
                "other extensions are not exercised; "
                "not an audit",
        "token_program_id": behavior.TOKEN_2022_PROGRAM_ID,
        "multisig_len": MULTISIG_LEN,
        "members": [chain.b58encode(m) for m in members],
        "multisig_account": chain.b58encode(multisig),
        "mint": chain.b58encode(mint),
        "mint_len": EXT_MINT_LEN,
        "account_len": EXT_ACCOUNT_LEN,
        "ata_len": EXT_ATA_LEN,
        "ata_address": chain.b58encode(ata),
        "ata_bump": ata_bump,
        "ata_owner": chain.b58encode(ata_owner.pubkey),
        "fee_basis_points": EXT_FEE_BASIS_POINTS,
        "fee_maximum": EXT_FEE_MAXIMUM,
        "fee_epoch": epoch,
        "src_owner": chain.b58encode(holder.pubkey),
        "dst_owner": chain.b58encode(dst_owner.pubkey),
        "src_amount_before": EXT_SRC_AMOUNT,
        "dst_amount_before": EXT_DST_AMOUNT_BEFORE,
        "supply_after": final_model["supply"],
        "src_amount_after": final_model["src_amount"],
        "dst_amount_after": final_model["dst_amount"],
        "dst_withheld_after": final_model["dst_withheld"],
        "fee_dst_amount_after": final_model["fee_dst_amount"],
        "ata_amount_after": final_model["ata_amount"],
        "ata_withheld_after": final_model["ata_withheld"],
        "ata_tail_hex": final["ata"][1][
            behavior.ACCOUNT_LEN:].hex()
            if final["ata"][1] else None,
        "expected_ata_tail_hex": extension_ata_bytes(
            mint, ata_owner.pubkey, final_model["ata_amount"],
            final_model["ata_withheld"])[
                behavior.ACCOUNT_LEN:].hex(),
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "bytes_match": {
            role: final[role][1]
            == modeled_state(final_model)[role]
            for role in watched},
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "mint_decoded": behavior.decode_mint(final["mint"][1]),
        "src_decoded": behavior.decode_account(final["src"][1]),
        "dst_decoded": behavior.decode_account(final["dst"][1]),
        "fee_dst_decoded":
            behavior.decode_account(final["fee_dst"][1]),
        "ata_decoded":
            behavior.decode_account(final["ata"][1]),
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["actual_ok"])
        and all(leg["bytes_match"].values()))
    return leg


# --- pinned Token-2022 default-state multisig leg ----------------
# The extension leg above left rotating either extension
# authority unexercised; this leg rotates them, and adds
# the DefaultAccountState extension neither earlier
# extension leg carried. One 2-of-3 multisig starts as
# the mint's freeze authority, transfer-fee config
# authority, withdraw-withheld authority, and permanent
# delegate. Layouts and instruction shapes are the SPL
# Token-2022 interface's (checked against its docs and
# source, not guessed): DefaultAccountState is extension
# type 6 with a one-byte AccountState value (1
# initialized, 2 frozen); InitializeDefaultAccountState
# is data [28, 0, state], the mint alone writable, before
# InitializeMint2 like the other extensions;
# UpdateDefaultAccountState is data [28, 1, state] with
# accounts mint writable, the freeze authority, then the
# multisig signer accounts, and only the freeze
# authority may call it. SetAuthority (data [6, type]
# plus the new authority COption, accounts mint,
# authority, signer accounts) rotates the extension
# authorities by type: 4 transfer-fee config, 5
# withheld-withdraw, 8 permanent delegate. The mint is
# 319 bytes: base and padding to 165, account type 1,
# then the TransferFeeConfig, PermanentDelegate, and
# DefaultAccountState TLVs in initialization order.
# New plain accounts and ATAs start frozen and refuse
# minting and inbound transfers until the multisig
# thaws them at threshold; updating the default to
# initialized changes only accounts created after it.
# Exact bytes and lamports of every watched account are
# compared after every case, refusals included.
# SetTransferFee, harvesting, withdrawing withheld
# fees, rotating the freeze or mint authority, clearing
# an extension authority to none, and other extensions
# are not exercised.
DEFAULT_STATE_MINT_LEN = 319
ACCOUNT_STATE_INITIALIZED = 1
ACCOUNT_STATE_FROZEN = 2
DEFAULT_STATE_SRC_AMOUNT = 1_000_000
DEFAULT_STATE_LATE_TRANSFER = 10_000
DEFAULT_STATE_LATE_FEE = 250


def initialize_default_account_state_instruction(mint, state):
    """InitializeDefaultAccountState tuple. Pure. Data
    [28, 0, state]; the mint alone, writable."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True)], bytes([28, 0, state]))


def update_default_account_state_instruction(
        mint, authority, signer_accounts, state,
        authority_signer=False):
    """UpdateDefaultAccountState tuple. Pure. Data
    [28, 1, state]; accounts are the mint writable, the
    freeze authority, then the multisig signer accounts.
    authority_signer is the single-key form."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([28, 1, state]))


def default_state_mint_bytes(mint_authority, freeze_authority,
                             config_authority,
                             withdraw_authority,
                             permanent_delegate, default_state,
                             supply, epoch):
    """Exact modeled bytes of the default-state mint.
    Pure. The 82-byte base mint (the payer mint
    authority, the multisig freeze authority), padding
    to 165, account type 1, the TransferFeeConfig TLV
    (both authorities modeled separately so a rotation
    of one slot is visible, nothing withheld on the
    mint, older and newer fees stamped with the
    initialization epoch), the PermanentDelegate TLV,
    then the DefaultAccountState TLV, in the order the
    leg initializes them."""
    fee = struct.pack("<QQH", epoch, EXT_FEE_MAXIMUM,
                      EXT_FEE_BASIS_POINTS)
    return (behavior.encode_mint({
                "initialized": True,
                "decimals": behavior.DECIMALS,
                "supply": supply,
                "mint_authority": mint_authority,
                "freeze_authority": freeze_authority})
            + bytes(behavior.ACCOUNT_LEN - behavior.MINT_LEN)
            + bytes([1])
            + struct.pack("<HH", 1, 108)
            + config_authority + withdraw_authority
            + struct.pack("<Q", 0)
            + fee + fee
            + struct.pack("<HH", 12, 32) + permanent_delegate
            + struct.pack("<HH", 6, 1) + bytes([default_state]))


def multisig_default_state_cases(addresses):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. addresses carries member_a..c,
    mallory, holder, payer, ata_owner, late_ata_owner,
    multisig, mint, src, dst, ata, late_ata, and the
    three rotation targets new_config_authority,
    new_withdraw_authority, and new_permanent_delegate.
    The multisig is already initialized 2-of-3 and is
    the freeze, fee config, withdraw, and permanent
    delegate authority; the payer is mint authority;
    src and dst exist frozen and empty, neither ATA
    exists. Model is the exact state after the case:
    supply, each account's amount, withheld fee, and
    base state, whether each ATA exists, which role
    holds each extension authority, and the default
    state. Each refusal differs from a succeeding
    instruction in one respect -- threshold, repetition,
    signer set, authority account, the account being
    frozen, or the extension already being initialized.
    The payer-signed mint cases name no extra signers:
    the fee payer is the mint authority."""
    members = [addresses[role] for role in
               ("member_a", "member_b", "member_c")]
    a, b, c = members
    multisig, mint = addresses["multisig"], addresses["mint"]
    src, dst = addresses["src"], addresses["dst"]
    ata, late_ata = addresses["ata"], addresses["late_ata"]
    holder, mallory = addresses["holder"], addresses["mallory"]
    payer = addresses["payer"]
    new_config = addresses["new_config_authority"]
    new_withdraw = addresses["new_withdraw_authority"]
    new_delegate = addresses["new_permanent_delegate"]
    token_key = chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    frozen = ACCOUNT_STATE_FROZEN
    live = ACCOUNT_STATE_INITIALIZED
    before = {
        "supply": 0, "src_amount": 0, "src_state": frozen,
        "dst_amount": 0, "dst_withheld": 0,
        "dst_state": frozen,
        "ata_exists": False, "ata_amount": 0,
        "ata_withheld": 0, "ata_state": frozen,
        "late_ata_exists": False, "late_ata_amount": 0,
        "late_ata_withheld": 0, "late_ata_state": live,
        "config_authority": "multisig",
        "withdraw_authority": "multisig",
        "permanent_delegate": "multisig",
        "default_state": frozen}
    src_thawed = {**before, "src_state": live}
    funded = {**src_thawed, "supply": DEFAULT_STATE_SRC_AMOUNT,
              "src_amount": DEFAULT_STATE_SRC_AMOUNT}
    dst_thawed = {**funded, "dst_state": live}
    after_first = {
        **dst_thawed,
        "src_amount": DEFAULT_STATE_SRC_AMOUNT
                      - EXT_FIRST_TRANSFER,
        "dst_amount": EXT_FIRST_TRANSFER - EXT_FIRST_FEE,
        "dst_withheld": EXT_FIRST_FEE}
    ata_created = {**after_first, "ata_exists": True}
    ata_thawed = {**ata_created, "ata_state": live}
    after_ata = {
        **ata_thawed,
        "src_amount": ata_thawed["src_amount"]
                      - EXT_ATA_TRANSFER,
        "ata_amount": EXT_ATA_TRANSFER - EXT_ATA_FEE,
        "ata_withheld": EXT_ATA_FEE}
    config_rotated = {**after_ata,
                      "config_authority":
                          "new_config_authority"}
    withdraw_rotated = {**config_rotated,
                        "withdraw_authority":
                            "new_withdraw_authority"}
    delegate_rotated = {**withdraw_rotated,
                        "permanent_delegate":
                            "new_permanent_delegate"}
    after_delegate = {
        **delegate_rotated,
        "src_amount": delegate_rotated["src_amount"]
                      - EXT_DELEGATE_TRANSFER,
        "dst_amount": delegate_rotated["dst_amount"]
                      + EXT_DELEGATE_TRANSFER
                      - EXT_DELEGATE_FEE,
        "dst_withheld": delegate_rotated["dst_withheld"]
                        + EXT_DELEGATE_FEE}
    default_live = {**after_delegate, "default_state": live}
    late_created = {**default_live, "late_ata_exists": True}
    after_late = {
        **late_created,
        "src_amount": late_created["src_amount"]
                      - DEFAULT_STATE_LATE_TRANSFER,
        "late_ata_amount": DEFAULT_STATE_LATE_TRANSFER
                           - DEFAULT_STATE_LATE_FEE,
        "late_ata_withheld": DEFAULT_STATE_LATE_FEE}

    def thaw(account, authority, signer_accounts,
             authority_signer=False):
        return multisig_freeze_instruction(
            account, mint, authority, signer_accounts,
            behavior.TOKEN_2022_PROGRAM_ID, thaw=True,
            authority_signer=authority_signer)

    def mint_to(amount):
        return (token_key,
                [(mint, False, True), (src, False, True),
                 (payer, True, False)],
                bytes([7]) + struct.pack("<Q", amount))

    def transfer(dest, authority, signer_accounts, amount,
                 authority_signer=False):
        return extension_transfer_checked_instruction(
            src, mint, dest, authority, signer_accounts,
            amount, authority_signer)

    def create_ata(address, owner):
        return (chain.b58decode(ATA_PROGRAM_ID),
                [(payer, True, True), (address, False, True),
                 (owner, False, False), (mint, False, False),
                 (system_key, False, False),
                 (token_key, False, False)],
                b"\x00")

    def rotate(authority, signer_accounts, authority_type,
               new_authority, authority_signer=False):
        return multisig_set_authority_instruction(
            mint, authority, signer_accounts, authority_type,
            new_authority, behavior.TOKEN_2022_PROGRAM_ID,
            authority_signer=authority_signer)

    def update_default(authority, signer_accounts,
                       authority_signer=False):
        return update_default_account_state_instruction(
            mint, authority, signer_accounts, live,
            authority_signer)

    threshold = "one member is below the 2-of-3 threshold"
    duplicate = ("one member listed twice is still one "
                 "distinct member")
    nonmember = ("a nonmember signature does not count "
                 "toward the threshold")
    return [
        ("reinitialize-default-account-state",
         initialize_default_account_state_instruction(
             mint, frozen),
         False, "the default state cannot be initialized "
                "after the mint", (), before),
        ("mint-to-frozen-src", mint_to(DEFAULT_STATE_SRC_AMOUNT),
         False, "the source account starts frozen, so it "
                "cannot be minted to", (), before),
        ("thaw-src-one-member", thaw(src, multisig, [(a, True)]),
         False, threshold, ("member_a",), before),
        ("thaw-src-duplicate-member",
         thaw(src, multisig, [(a, True), (a, True)]),
         False, duplicate, ("member_a",), before),
        ("thaw-src-member-and-nonmember",
         thaw(src, multisig, [(a, True), (mallory, True)]),
         False, nonmember, ("member_a", "mallory"), before),
        ("thaw-src-wrong-authority",
         thaw(src, mallory, [], authority_signer=True),
         False, "the signer is not the freeze authority",
         ("mallory",), before),
        ("thaw-src-two-members",
         thaw(src, multisig, [(a, True), (b, True)]),
         True, None, ("member_a", "member_b"), src_thawed),
        ("mint-to-thawed-src",
         mint_to(DEFAULT_STATE_SRC_AMOUNT),
         True, None, (), funded),
        ("transfer-to-frozen-dst",
         transfer(dst, holder, [], EXT_FIRST_TRANSFER,
                  authority_signer=True),
         False, "the destination account starts frozen, "
                "so its balance cannot change",
         ("holder",), funded),
        ("thaw-dst-two-members",
         thaw(dst, multisig, [(b, True), (c, True)]),
         True, None, ("member_b", "member_c"), dst_thawed),
        ("transfer-checked-to-thawed-dst",
         transfer(dst, holder, [], EXT_FIRST_TRANSFER,
                  authority_signer=True),
         True, None, ("holder",), after_first),
        ("create-ata-default-frozen",
         create_ata(ata, addresses["ata_owner"]),
         True, None, (), ata_created),
        ("transfer-to-frozen-ata",
         transfer(ata, holder, [], EXT_ATA_TRANSFER,
                  authority_signer=True),
         False, "the ATA starts frozen like the plain "
                "accounts", ("holder",), ata_created),
        ("thaw-ata-two-members",
         thaw(ata, multisig, [(a, True), (c, True)]),
         True, None, ("member_a", "member_c"), ata_thawed),
        ("transfer-checked-to-thawed-ata",
         transfer(ata, holder, [], EXT_ATA_TRANSFER,
                  authority_signer=True),
         True, None, ("holder",), after_ata),
        ("rotate-fee-config-one-member",
         rotate(multisig, [(a, True)], 4, new_config),
         False, threshold, ("member_a",), after_ata),
        ("rotate-fee-config-duplicate-member",
         rotate(multisig, [(a, True), (a, True)], 4,
                new_config),
         False, duplicate, ("member_a",), after_ata),
        ("rotate-fee-config-member-and-nonmember",
         rotate(multisig, [(a, True), (mallory, True)], 4,
                new_config),
         False, nonmember, ("member_a", "mallory"), after_ata),
        ("rotate-fee-config-wrong-authority",
         rotate(mallory, [], 4, new_config,
                authority_signer=True),
         False, "the signer is not the transfer-fee "
                "config authority", ("mallory",), after_ata),
        ("rotate-fee-config-two-members",
         rotate(multisig, [(a, True), (b, True)], 4,
                new_config),
         True, None, ("member_a", "member_b"), config_rotated),
        ("rotate-fee-config-by-former-multisig",
         rotate(multisig, [(a, True), (b, True)], 4, mallory),
         False, "the multisig is no longer the "
                "transfer-fee config authority",
         ("member_a", "member_b"), config_rotated),
        ("rotate-withdraw-one-member",
         rotate(multisig, [(c, True)], 5, new_withdraw),
         False, threshold, ("member_c",), config_rotated),
        ("rotate-withdraw-two-members",
         rotate(multisig, [(b, True), (c, True)], 5,
                new_withdraw),
         True, None, ("member_b", "member_c"),
         withdraw_rotated),
        ("rotate-permanent-delegate-one-member",
         rotate(multisig, [(a, True)], 8, new_delegate),
         False, threshold, ("member_a",), withdraw_rotated),
        ("rotate-permanent-delegate-duplicate-member",
         rotate(multisig, [(a, True), (a, True)], 8,
                new_delegate),
         False, duplicate, ("member_a",), withdraw_rotated),
        ("rotate-permanent-delegate-member-and-nonmember",
         rotate(multisig, [(a, True), (mallory, True)], 8,
                new_delegate),
         False, nonmember, ("member_a", "mallory"),
         withdraw_rotated),
        ("rotate-permanent-delegate-wrong-authority",
         rotate(mallory, [], 8, new_delegate,
                authority_signer=True),
         False, "the signer is not the permanent delegate",
         ("mallory",), withdraw_rotated),
        ("rotate-permanent-delegate-two-members",
         rotate(multisig, [(a, True), (c, True)], 8,
                new_delegate),
         True, None, ("member_a", "member_c"),
         delegate_rotated),
        ("permanent-delegate-transfer-by-former-multisig",
         transfer(dst, multisig, [(a, True), (b, True)],
                  EXT_DELEGATE_TRANSFER),
         False, "the multisig is no longer the permanent "
                "delegate", ("member_a", "member_b"),
         delegate_rotated),
        ("permanent-delegate-transfer-by-new-delegate",
         transfer(dst, new_delegate, [],
                  EXT_DELEGATE_TRANSFER,
                  authority_signer=True),
         True, None, ("new_permanent_delegate",),
         after_delegate),
        ("update-default-state-one-member",
         update_default(multisig, [(a, True)]),
         False, threshold, ("member_a",), after_delegate),
        ("update-default-state-duplicate-member",
         update_default(multisig, [(a, True), (a, True)]),
         False, duplicate, ("member_a",), after_delegate),
        ("update-default-state-member-and-nonmember",
         update_default(multisig,
                        [(a, True), (mallory, True)]),
         False, nonmember, ("member_a", "mallory"),
         after_delegate),
        ("update-default-state-wrong-authority",
         update_default(mallory, [], authority_signer=True),
         False, "the signer is not the freeze authority",
         ("mallory",), after_delegate),
        ("update-default-state-two-members",
         update_default(multisig, [(b, True), (c, True)]),
         True, None, ("member_b", "member_c"), default_live),
        ("create-late-ata-default-initialized",
         create_ata(late_ata, addresses["late_ata_owner"]),
         True, None, (), late_created),
        ("transfer-checked-to-late-ata",
         transfer(late_ata, holder, [],
                  DEFAULT_STATE_LATE_TRANSFER,
                  authority_signer=True),
         True, None, ("holder",), after_late),
    ]


def _multisig_default_state_leg(url, payer):
    """Token-2022 default state and extension authority
    rotation under a 2-of-3 multisig.

    Setup creates and initializes the multisig, creates
    the 319-byte mint, initializes TransferFeeConfig,
    PermanentDelegate, and DefaultAccountState (frozen)
    naming the multisig before InitializeMint2 (the
    validator payer is mint authority, the multisig
    freeze authority), and creates 178-byte source and
    destination accounts, which start frozen and empty.
    The multisig_default_state_cases sequence then runs
    as signed transactions with the validator payer as
    fee payer; bytes and lamports of the multisig,
    mint, source, destination, ATA, and late ATA are
    read back after every case and compared to the
    exact modeled state, refusals included. The fee
    fields are stamped with the epoch read before the
    mint initializes, so the mint byte comparison stays
    exact on either backend. Genesis preload of the
    pinned Token-2022 bytes, as in the other legs; not
    an audit."""
    token_key = chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID)
    system_key = chain.b58decode(SYSTEM_PROGRAM)

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-default-state-{name}".encode()
        ).digest())

    member_kps = {role: throwaway(role.replace("_", "-"))
                  for role in ("member_a", "member_b",
                               "member_c")}
    holder = throwaway("holder")
    dst_owner = throwaway("destination-owner")
    ata_owner = throwaway("ata-owner")
    late_ata_owner = throwaway("late-ata-owner")
    mallory = throwaway("mallory")
    new_config = throwaway("new-config-authority")
    new_withdraw = throwaway("new-withdraw-authority")
    new_delegate = throwaway("new-permanent-delegate")
    account_kps = {
        role: throwaway(role.replace("_", "-"))
        for role in ("multisig", "mint", "src", "dst")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"multisig": MULTISIG_LEN,
              "mint": DEFAULT_STATE_MINT_LEN,
              "src": EXT_ACCOUNT_LEN, "dst": EXT_ACCOUNT_LEN}
    rents = {}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        rents[role] = rent
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, spaces[role])
            + token_key)])
    multisig = account_kps["multisig"].pubkey
    mint = account_kps["mint"].pubkey
    src = account_kps["src"].pubkey
    dst = account_kps["dst"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    send_step("initialize-multisig", [payer], [
        initialize_multisig_instruction(
            multisig, members, MULTISIG_M,
            behavior.TOKEN_2022_PROGRAM_ID)])
    epoch = _rpc(url, "getEpochInfo", [])["epoch"]
    send_step("initialize-transfer-fee-config", [payer], [
        initialize_transfer_fee_config_instruction(
            mint, multisig, multisig)])
    send_step("initialize-permanent-delegate", [payer], [
        initialize_permanent_delegate_instruction(
            mint, multisig)])
    send_step("initialize-default-account-state", [payer], [
        initialize_default_account_state_instruction(
            mint, ACCOUNT_STATE_FROZEN)])
    send_step("initialize-mint", [payer], [
        initialize_mint2_instruction(
            mint, behavior.DECIMALS, payer.pubkey, multisig,
            behavior.TOKEN_2022_PROGRAM_ID)])
    for step, account, owner in (
            ("initialize-src", src, holder.pubkey),
            ("initialize-dst", dst, dst_owner.pubkey)):
        send_step(step, [payer], [
            initialize_account3_instruction(
                account, mint, owner,
                behavior.TOKEN_2022_PROGRAM_ID)])
    ata, ata_bump = ata_address(
        ata_owner.pubkey, mint, behavior.TOKEN_2022_PROGRAM_ID)
    late_ata, late_ata_bump = ata_address(
        late_ata_owner.pubkey, mint,
        behavior.TOKEN_2022_PROGRAM_ID)
    ata_rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [EXT_ATA_LEN])
    authority_pubkeys = {
        "multisig": multisig,
        "new_config_authority": new_config.pubkey,
        "new_withdraw_authority": new_withdraw.pubkey,
        "new_permanent_delegate": new_delegate.pubkey}

    def modeled_state(model):
        return {
            "multisig": multisig_bytes(MULTISIG_M, members),
            "mint": default_state_mint_bytes(
                payer.pubkey, multisig,
                authority_pubkeys[model["config_authority"]],
                authority_pubkeys[model["withdraw_authority"]],
                authority_pubkeys[model["permanent_delegate"]],
                model["default_state"], model["supply"],
                epoch),
            "src": extension_account_bytes(
                mint, holder.pubkey, model["src_amount"], 0,
                state=model["src_state"]),
            "dst": extension_account_bytes(
                mint, dst_owner.pubkey, model["dst_amount"],
                model["dst_withheld"], state=model["dst_state"]),
            "ata": extension_ata_bytes(
                mint, ata_owner.pubkey, model["ata_amount"],
                model["ata_withheld"], state=model["ata_state"])
                if model["ata_exists"] else None,
            "late_ata": extension_ata_bytes(
                mint, late_ata_owner.pubkey,
                model["late_ata_amount"],
                model["late_ata_withheld"],
                state=model["late_ata_state"])
                if model["late_ata_exists"] else None,
        }

    def modeled_lamports(model):
        return {**rents,
                "ata": ata_rent if model["ata_exists"] else 0,
                "late_ata": ata_rent
                if model["late_ata_exists"] else 0}

    watched = {"multisig": multisig, "mint": mint, "src": src,
               "dst": dst, "ata": ata, "late_ata": late_ata}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    addresses = {
        **watched, "holder": holder.pubkey,
        "mallory": mallory.pubkey, "payer": payer.pubkey,
        "ata_owner": ata_owner.pubkey,
        "late_ata_owner": late_ata_owner.pubkey,
        "new_config_authority": new_config.pubkey,
        "new_withdraw_authority": new_withdraw.pubkey,
        "new_permanent_delegate": new_delegate.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    signer_kps = {**member_kps, "holder": holder,
                  "mallory": mallory,
                  "new_permanent_delegate": new_delegate}
    cases = multisig_default_state_cases(addresses)
    pre_model = cases[0][5]
    previous = snapshot()
    pre_state_match = all(
        previous[role]
        == (modeled_lamports(pre_model)[role],
            modeled_state(pre_model)[role])
        for role in watched)
    rows = []
    final_model = pre_model
    for label, instruction, expect_ok, reason, signers, \
            model in cases:
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        expected_lamports = modeled_lamports(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == expected_lamports[role]
                for role in watched),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
        final_model = model
    final = previous
    leg = {
        "note": "pinned Token-2022 bytes preloaded at its "
                "canonical id, as in the token legs; one "
                "2-of-3 multisig starts as the 319-byte "
                "mint's freeze authority, transfer-fee "
                "config authority, withdraw-withheld "
                "authority, and permanent delegate, and "
                "the DefaultAccountState extension starts "
                "frozen. New plain accounts and the ATA "
                "start frozen, refuse minting and inbound "
                "transfers, and thaw only at threshold; "
                "SetAuthority rotates the fee config "
                "(type 4), withdraw (type 5), and "
                "permanent delegate (type 8) authorities "
                "only at threshold, the former multisig "
                "then refused and the rotated permanent "
                "delegate live; UpdateDefaultAccountState "
                "moves the default to initialized only at "
                "threshold and only accounts created "
                "after it start initialized. Exact bytes "
                "and lamports are compared after every "
                "case. SetTransferFee, harvesting, "
                "withdrawing withheld fees, rotating the "
                "freeze or mint authority, clearing an "
                "extension authority, and other "
                "extensions are not exercised; not an "
                "audit",
        "token_program_id": behavior.TOKEN_2022_PROGRAM_ID,
        "multisig_len": MULTISIG_LEN,
        "members": [chain.b58encode(m) for m in members],
        "multisig_account": chain.b58encode(multisig),
        "mint": chain.b58encode(mint),
        "mint_len": DEFAULT_STATE_MINT_LEN,
        "account_len": EXT_ACCOUNT_LEN,
        "ata_len": EXT_ATA_LEN,
        "ata_address": chain.b58encode(ata),
        "ata_bump": ata_bump,
        "ata_owner": chain.b58encode(ata_owner.pubkey),
        "late_ata_address": chain.b58encode(late_ata),
        "late_ata_bump": late_ata_bump,
        "late_ata_owner": chain.b58encode(late_ata_owner.pubkey),
        "fee_basis_points": EXT_FEE_BASIS_POINTS,
        "fee_maximum": EXT_FEE_MAXIMUM,
        "fee_epoch": epoch,
        "src_owner": chain.b58encode(holder.pubkey),
        "dst_owner": chain.b58encode(dst_owner.pubkey),
        "freeze_authority": chain.b58encode(multisig),
        "config_authority_after": new_config.address,
        "withdraw_authority_after": new_withdraw.address,
        "permanent_delegate_after": new_delegate.address,
        "default_state_before": ACCOUNT_STATE_FROZEN,
        "default_state_after": final_model["default_state"],
        "supply_after": final_model["supply"],
        "src_amount_after": final_model["src_amount"],
        "src_state_after": final_model["src_state"],
        "dst_amount_after": final_model["dst_amount"],
        "dst_withheld_after": final_model["dst_withheld"],
        "dst_state_after": final_model["dst_state"],
        "ata_amount_after": final_model["ata_amount"],
        "ata_withheld_after": final_model["ata_withheld"],
        "ata_state_after": final_model["ata_state"],
        "late_ata_amount_after":
            final_model["late_ata_amount"],
        "late_ata_withheld_after":
            final_model["late_ata_withheld"],
        "late_ata_state_after": final_model["late_ata_state"],
        "mint_tail_hex": final["mint"][1][
            behavior.ACCOUNT_LEN:].hex()
            if final["mint"][1] else None,
        "expected_mint_tail_hex": modeled_state(final_model)[
            "mint"][behavior.ACCOUNT_LEN:].hex(),
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "bytes_match": {
            role: final[role][1]
            == modeled_state(final_model)[role]
            for role in watched},
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "mint_decoded": behavior.decode_mint(final["mint"][1]),
        "src_decoded": behavior.decode_account(final["src"][1]),
        "dst_decoded": behavior.decode_account(final["dst"][1]),
        "ata_decoded":
            behavior.decode_account(final["ata"][1]),
        "late_ata_decoded":
            behavior.decode_account(final["late_ata"][1]),
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["actual_ok"])
        and all(leg["bytes_match"].values()))
    return leg

# --- pinned Token-2022 non-transferable/interest multisig leg --
# The extension legs above left the NonTransferable and
# InterestBearingConfig extensions unexercised; this leg
# puts both on one mint, with one 2-of-3 multisig as the
# rate authority. Layouts and instruction shapes are the
# SPL Token-2022 interface's (checked against its docs
# and source, not guessed): NonTransferable is extension
# type 9 with an empty value, InterestBearingConfig is
# type 10 with a 52-byte value (rate authority
# OptionalNonZeroPubkey, initialization timestamp i64,
# pre-update average rate i16 basis points, last update
# timestamp i64, current rate i16), NonTransferableAccount
# is type 13 empty, and ImmutableOwner is type 7 empty.
# InitializeNonTransferableMint is data [32], the mint
# alone writable; the interest-bearing extension is
# instruction 33 with sub-instruction 0 initialize (data
# [33, 0] plus the rate authority as a plain
# OptionalNonZeroPubkey -- 32 bytes, zero for none, no
# COption tag -- and the rate i16, the mint alone
# writable) and 1 update rate (data
# [33, 1] plus the rate i16; accounts mint writable,
# the rate authority, then the multisig signer
# accounts). SetAuthority type 7 rotates the rate
# authority. Both extensions initialize before
# InitializeMint2, and re-initializing either after is
# refused. The mint is 226 bytes: base and padding to
# 165, account type 1, then the NonTransferable and
# InterestBearingConfig TLVs in initialization order.
# Token accounts are 174 bytes: InitializeAccount adds
# the NonTransferableAccount and ImmutableOwner TLVs
# the mint requires, and the ATA carries the same pair
# (the Associated Token program initializes ImmutableOwner
# first, so the ATA tail order differs from the plain
# accounts'). Transfers and owner reassignment are
# refused; minting and burning still work. UpdateRate
# stamps the clock into the last update timestamp and
# folds the old rate into the pre-update average by the
# time-weighted formula, so the runner reads the
# timestamps back, checks them monotonic, and recomputes
# the average from them; every other byte and every
# lamport is exact modeled state after every case,
# refusals included. AmountToUiAmount display amounts,
# a negative rate, and other extensions are not
# exercised.
NTI_MINT_LEN = 226
NTI_ACCOUNT_LEN = 174
NTI_ATA_LEN = 174
NTI_INITIAL_RATE = 500
NTI_UPDATED_RATE = 1_000
NTI_FINAL_RATE = 250
NTI_SRC_AMOUNT = 1_000_000
NTI_DST_AMOUNT_BEFORE = 7
NTI_TRANSFER_AMOUNT = 100_000
NTI_APPROVE_AMOUNT = 50_000
NTI_DELEGATE_TRANSFER = 1_000
NTI_MINT_TO_DST = 100_000
NTI_BURN_SRC = 10_000
NTI_BURN_DST = 7
NTI_MINT_TO_ATA = 40_000


def initialize_non_transferable_instruction(mint):
    """InitializeNonTransferableMint tuple. Pure. Data
    [32]; the mint alone, writable."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True)], bytes([32]))


def initialize_interest_bearing_instruction(
        mint, rate_authority, rate):
    """Initialize interest-bearing config tuple. Pure.
    Data [33, 0] plus the rate authority as a plain
    OptionalNonZeroPubkey (32 bytes, zero for none --
    no COption tag, unlike the transfer-fee
    authorities) and the rate as i16 basis points;
    the mint alone, writable."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True)],
            bytes([33, 0])
            + (rate_authority or bytes(32))
            + struct.pack("<h", rate))


def update_rate_instruction(mint, authority, signer_accounts,
                            rate, authority_signer=False):
    """UpdateRate tuple. Pure. Data [33, 1] plus the
    rate as i16 basis points; accounts are the mint
    writable, the rate authority, then the multisig
    signer accounts. authority_signer is the
    single-key form."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([33, 1]) + struct.pack("<h", rate))


def time_weighted_average_rate(initialization_timestamp,
                               pre_update_average_rate,
                               last_update_timestamp,
                               current_rate, now):
    """Pre-update average after an UpdateRate at `now`.
    Pure: the average of the pre-update rate over
    [initialization, last update] and the current rate
    over [last update, now], integer-divided over the
    whole span, as the pinned program computes it. A
    zero-length span keeps the current rate."""
    total = now - initialization_timestamp
    if total == 0:
        return current_rate
    weighted = (pre_update_average_rate
                * (last_update_timestamp
                   - initialization_timestamp)
                + current_rate
                * (now - last_update_timestamp))
    return int(weighted / total) if weighted < 0 \
        else weighted // total


def nontransferable_interest_mint_bytes(
        mint_authority, rate_authority, supply,
        initialization_timestamp, pre_update_average_rate,
        last_update_timestamp, current_rate):
    """Exact modeled bytes of the non-transferable,
    interest-bearing mint. Pure. The 82-byte base mint
    (the payer mint authority, no freeze authority),
    padding to 165, account type 1, the empty
    NonTransferable TLV, then the InterestBearingConfig
    TLV; a cleared rate authority is the zero pubkey
    slot. The timestamps are the ones read back from
    the mint, checked monotonic by the runner."""
    return (behavior.encode_mint({
                "initialized": True,
                "decimals": behavior.DECIMALS,
                "supply": supply,
                "mint_authority": mint_authority,
                "freeze_authority": None})
            + bytes(behavior.ACCOUNT_LEN - behavior.MINT_LEN)
            + bytes([1])
            + struct.pack("<HH", 9, 0)
            + struct.pack("<HH", 10, 52)
            + (rate_authority or bytes(32))
            + struct.pack("<qhqh",
                          initialization_timestamp,
                          pre_update_average_rate,
                          last_update_timestamp,
                          current_rate))


def nontransferable_account_bytes(mint, owner, amount,
                                  delegate=None,
                                  delegated_amount=0,
                                  ata=False):
    """Exact modeled bytes of a token account for the
    non-transferable mint. Pure: the 165-byte base
    account, account type 2, and the empty
    NonTransferableAccount and ImmutableOwner TLVs.
    Plain accounts get the pair from InitializeAccount
    in that order; the ATA gets ImmutableOwner from
    the Associated Token program first, so its tail
    order is reversed."""
    tail = (struct.pack("<HH", 7, 0)
            + struct.pack("<HH", 13, 0) if ata else
            struct.pack("<HH", 13, 0)
            + struct.pack("<HH", 7, 0))
    return (behavior.encode_account({
                "initialized": True, "mint": mint,
                "owner": owner, "amount": amount,
                "delegate": delegate, "state": 1,
                "is_native": None,
                "delegated_amount": delegated_amount,
                "close_authority": None})
            + bytes([2]) + tail)


def interest_config_decode(data):
    """Decoded InterestBearingConfig fields of the
    leg's mint bytes, or None if the tail is not the
    modeled NonTransferable + InterestBearingConfig
    pair. Pure. A zero rate authority slot decodes as
    None."""
    if not data or len(data) != NTI_MINT_LEN:
        return None
    if data[165] != 1:
        return None
    if struct.unpack_from("<HH", data, 166) != (9, 0):
        return None
    if struct.unpack_from("<HH", data, 170) != (10, 52):
        return None
    authority = data[174:206]
    init_ts, pre_rate, last_ts, current_rate = \
        struct.unpack_from("<qhqh", data, 206)
    return {
        "rate_authority": (None if authority == bytes(32)
                           else authority),
        "initialization_timestamp": init_ts,
        "pre_update_average_rate": pre_rate,
        "last_update_timestamp": last_ts,
        "current_rate": current_rate,
    }


def multisig_nontransferable_interest_cases(addresses):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. addresses carries member_a..c,
    mallory, holder, dst_owner, payer, ata_owner,
    new_rate_authority, multisig, mint, src, dst, and
    ata. The multisig is already initialized 2-of-3
    and is the rate authority; the payer is mint
    authority; src and dst exist funded, the ATA does
    not. Model is the exact state after the case:
    supply, each account's amount, whether the ATA
    exists, the source delegate and delegated amount,
    which role holds the rate authority (None once
    cleared), the current rate, and the rate stage
    (0 initial, 1 after the multisig update, 2 after
    the rotated authority's update; the runner derives
    the pre-update average from the read-back
    timestamps). Each refusal differs from a succeeding
    instruction in one respect -- threshold, repetition,
    signer set, authority account, the mint being
    non-transferable, the owner being immutable, or
    the extension already being initialized. The
    payer-signed mint cases name no extra signers: the
    fee payer is the mint authority."""
    members = [addresses[role] for role in
               ("member_a", "member_b", "member_c")]
    a, b, c = members
    multisig, mint = addresses["multisig"], addresses["mint"]
    src, dst, ata = (addresses["src"], addresses["dst"],
                     addresses["ata"])
    holder, mallory = addresses["holder"], addresses["mallory"]
    dst_owner = addresses["dst_owner"]
    payer = addresses["payer"]
    new_authority = addresses["new_rate_authority"]
    token_key = chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    before = {
        "supply": NTI_SRC_AMOUNT + NTI_DST_AMOUNT_BEFORE,
        "src_amount": NTI_SRC_AMOUNT,
        "dst_amount": NTI_DST_AMOUNT_BEFORE,
        "ata_exists": False, "ata_amount": 0,
        "src_delegate": None, "delegated_amount": 0,
        "rate_authority": "multisig",
        "current_rate": NTI_INITIAL_RATE, "rate_stage": 0}
    approved = {**before, "src_delegate": "mallory",
                "delegated_amount": NTI_APPROVE_AMOUNT}
    minted_dst = {
        **before, "supply": before["supply"] + NTI_MINT_TO_DST,
        "dst_amount": before["dst_amount"] + NTI_MINT_TO_DST}
    burned_src = {
        **minted_dst,
        "supply": minted_dst["supply"] - NTI_BURN_SRC,
        "src_amount": minted_dst["src_amount"] - NTI_BURN_SRC}
    burned_dst = {
        **burned_src,
        "supply": burned_src["supply"] - NTI_BURN_DST,
        "dst_amount": burned_src["dst_amount"] - NTI_BURN_DST}
    ata_created = {**burned_dst, "ata_exists": True}
    ata_funded = {
        **ata_created,
        "supply": ata_created["supply"] + NTI_MINT_TO_ATA,
        "ata_amount": NTI_MINT_TO_ATA}
    rate_updated = {**ata_funded,
                    "current_rate": NTI_UPDATED_RATE,
                    "rate_stage": 1}
    rotated = {**rate_updated,
               "rate_authority": "new_rate_authority"}
    rate_updated_again = {**rotated,
                          "current_rate": NTI_FINAL_RATE,
                          "rate_stage": 2}
    cleared = {**rate_updated_again, "rate_authority": None}

    def transfer(dest, authority, signer_accounts, amount,
                 authority_signer=False):
        return extension_transfer_checked_instruction(
            src, mint, dest, authority, signer_accounts,
            amount, authority_signer)

    def mint_to(dest, amount):
        return (token_key,
                [(mint, False, True), (dest, False, True),
                 (payer, True, False)],
                bytes([7]) + struct.pack("<Q", amount))

    def update(authority, signer_accounts, rate,
               authority_signer=False):
        return update_rate_instruction(
            mint, authority, signer_accounts, rate,
            authority_signer)

    def rotate(authority, signer_accounts, new_authority,
               authority_signer=False):
        return multisig_set_authority_instruction(
            mint, authority, signer_accounts, 7,
            new_authority, behavior.TOKEN_2022_PROGRAM_ID,
            authority_signer=authority_signer)

    threshold = "one member is below the 2-of-3 threshold"
    duplicate = ("one member listed twice is still one "
                 "distinct member")
    nonmember = ("a nonmember signature does not count "
                 "toward the threshold")
    non_transferable = ("the mint is non-transferable, so "
                        "the balance cannot move")
    return [
        ("reinitialize-non-transferable",
         initialize_non_transferable_instruction(mint),
         False, "the non-transferable extension cannot "
                "be initialized after the mint", (), before),
        ("reinitialize-interest-bearing",
         initialize_interest_bearing_instruction(
             mint, multisig, NTI_INITIAL_RATE),
         False, "the interest-bearing config cannot be "
                "initialized after the mint", (), before),
        ("plain-transfer-non-transferable",
         (token_key,
          [(src, False, True), (dst, False, True),
           (holder, True, False)],
          bytes([3]) + struct.pack("<Q", NTI_TRANSFER_AMOUNT)),
         False, non_transferable, ("holder",), before),
        ("transfer-checked-non-transferable",
         transfer(dst, holder, [], NTI_TRANSFER_AMOUNT,
                  authority_signer=True),
         False, non_transferable, ("holder",), before),
        ("approve-checked-delegate",
         (token_key,
          [(src, False, True), (mint, False, False),
           (mallory, False, False), (holder, True, False)],
          bytes([13]) + struct.pack("<Q", NTI_APPROVE_AMOUNT)
          + bytes([behavior.DECIMALS])),
         True, None, ("holder",), approved),
        ("delegate-transfer-checked-non-transferable",
         transfer(dst, mallory, [], NTI_DELEGATE_TRANSFER,
                  authority_signer=True),
         False, "an approved delegate still cannot move "
                "non-transferable tokens", ("mallory",),
         approved),
        ("revoke-delegate",
         (token_key,
          [(src, False, True), (holder, True, False)],
          bytes([5])),
         True, None, ("holder",), before),
        ("set-authority-account-owner-immutable",
         multisig_set_authority_instruction(
             src, holder, [], 2, mallory,
             behavior.TOKEN_2022_PROGRAM_ID,
             authority_signer=True),
         False, "the account owner is immutable, so the "
                "account cannot be reassigned instead of "
                "transferring", ("holder",), before),
        ("mint-to-dst", mint_to(dst, NTI_MINT_TO_DST),
         True, None, (), minted_dst),
        ("burn-src",
         multisig_burn_instruction(
             src, mint, holder, [], NTI_BURN_SRC,
             behavior.TOKEN_2022_PROGRAM_ID,
             authority_signer=True),
         True, None, ("holder",), burned_src),
        ("burn-checked-dst",
         multisig_burn_instruction(
             dst, mint, dst_owner, [], NTI_BURN_DST,
             behavior.TOKEN_2022_PROGRAM_ID,
             authority_signer=True, checked=True),
         True, None, ("dst_owner",), burned_dst),
        ("create-ata-non-transferable",
         (chain.b58decode(ATA_PROGRAM_ID),
          [(payer, True, True), (ata, False, True),
           (addresses["ata_owner"], False, False),
           (mint, False, False), (system_key, False, False),
           (token_key, False, False)],
          b"\x00"),
         True, None, (), ata_created),
        ("mint-to-ata", mint_to(ata, NTI_MINT_TO_ATA),
         True, None, (), ata_funded),
        ("transfer-checked-to-ata",
         transfer(ata, holder, [], NTI_TRANSFER_AMOUNT,
                  authority_signer=True),
         False, non_transferable, ("holder",), ata_funded),
        ("create-ata-non-transferable-again",
         (chain.b58decode(ATA_PROGRAM_ID),
          [(payer, True, True), (ata, False, True),
           (addresses["ata_owner"], False, False),
           (mint, False, False), (system_key, False, False),
           (token_key, False, False)],
          b"\x00"),
         False, "the ATA already exists", (), ata_funded),
        ("update-rate-one-member",
         update(multisig, [(a, True)], NTI_UPDATED_RATE),
         False, threshold, ("member_a",), ata_funded),
        ("update-rate-duplicate-member",
         update(multisig, [(a, True), (a, True)],
                NTI_UPDATED_RATE),
         False, duplicate, ("member_a",), ata_funded),
        ("update-rate-member-and-nonmember",
         update(multisig, [(a, True), (mallory, True)],
                NTI_UPDATED_RATE),
         False, nonmember, ("member_a", "mallory"),
         ata_funded),
        ("update-rate-wrong-authority",
         update(mallory, [], NTI_UPDATED_RATE,
                authority_signer=True),
         False, "the signer is not the rate authority",
         ("mallory",), ata_funded),
        ("update-rate-two-members",
         update(multisig, [(a, True), (b, True)],
                NTI_UPDATED_RATE),
         True, None, ("member_a", "member_b"), rate_updated),
        ("rotate-rate-authority-one-member",
         rotate(multisig, [(c, True)], new_authority),
         False, threshold, ("member_c",), rate_updated),
        ("rotate-rate-authority-duplicate-member",
         rotate(multisig, [(c, True), (c, True)],
                new_authority),
         False, duplicate, ("member_c",), rate_updated),
        ("rotate-rate-authority-member-and-nonmember",
         rotate(multisig, [(c, True), (mallory, True)],
                new_authority),
         False, nonmember, ("member_c", "mallory"),
         rate_updated),
        ("rotate-rate-authority-wrong-authority",
         rotate(mallory, [], new_authority,
                authority_signer=True),
         False, "the signer is not the rate authority",
         ("mallory",), rate_updated),
        ("rotate-rate-authority-two-members",
         rotate(multisig, [(b, True), (c, True)],
                new_authority),
         True, None, ("member_b", "member_c"), rotated),
        ("update-rate-by-former-multisig",
         update(multisig, [(a, True), (b, True)],
                NTI_FINAL_RATE),
         False, "the multisig is no longer the rate "
                "authority", ("member_a", "member_b"),
         rotated),
        ("update-rate-by-new-authority",
         update(new_authority, [], NTI_FINAL_RATE,
                authority_signer=True),
         True, None, ("new_rate_authority",),
         rate_updated_again),
        ("clear-rate-authority",
         rotate(new_authority, [], None,
                authority_signer=True),
         True, None, ("new_rate_authority",), cleared),
        ("update-rate-after-clear",
         update(new_authority, [], NTI_INITIAL_RATE,
                authority_signer=True),
         False, "the rate authority is cleared, so the "
                "rate is locked", ("new_rate_authority",),
         cleared),
        ("rotate-rate-authority-after-clear",
         rotate(new_authority, [], mallory,
                authority_signer=True),
         False, "the rate authority is cleared, so it "
                "cannot be rotated back",
         ("new_rate_authority",), cleared),
    ]


def _multisig_nontransferable_interest_leg(url, payer):
    """Token-2022 non-transferable and interest-bearing
    extensions under a 2-of-3 multisig rate authority.

    Setup creates and initializes the multisig, creates
    the 226-byte mint, initializes NonTransferable and
    InterestBearingConfig naming the multisig before
    InitializeMint2 (the validator payer is mint
    authority, no freeze authority), creates 174-byte
    source and destination accounts, and funds both.
    The multisig_nontransferable_interest_cases
    sequence then runs as signed transactions with the
    validator payer as fee payer; bytes and lamports
    of the multisig, mint, source, destination, and
    ATA are read back after every case and compared to
    the exact modeled state, refusals included. The
    interest timestamps are read back from the mint:
    initialization and last update start equal, each
    successful UpdateRate must stamp a last update no
    earlier than the previous one and fold the average
    by the time-weighted formula, and no other case
    may move them. Genesis preload of the pinned
    Token-2022 bytes, as in the other legs; not an
    audit."""
    token_key = chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID)
    system_key = chain.b58decode(SYSTEM_PROGRAM)

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-nontransferable-interest-"
            f"{name}".encode()).digest())

    member_kps = {role: throwaway(role.replace("_", "-"))
                  for role in ("member_a", "member_b",
                               "member_c")}
    holder = throwaway("holder")
    dst_owner = throwaway("destination-owner")
    ata_owner = throwaway("ata-owner")
    mallory = throwaway("mallory")
    new_authority = throwaway("new-rate-authority")
    account_kps = {
        role: throwaway(role.replace("_", "-"))
        for role in ("multisig", "mint", "src", "dst")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"multisig": MULTISIG_LEN, "mint": NTI_MINT_LEN,
              "src": NTI_ACCOUNT_LEN, "dst": NTI_ACCOUNT_LEN}
    rents = {}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        rents[role] = rent
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, spaces[role])
            + token_key)])
    multisig = account_kps["multisig"].pubkey
    mint = account_kps["mint"].pubkey
    src = account_kps["src"].pubkey
    dst = account_kps["dst"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    send_step("initialize-multisig", [payer], [
        initialize_multisig_instruction(
            multisig, members, MULTISIG_M,
            behavior.TOKEN_2022_PROGRAM_ID)])
    send_step("initialize-non-transferable", [payer], [
        initialize_non_transferable_instruction(mint)])
    send_step("initialize-interest-bearing", [payer], [
        initialize_interest_bearing_instruction(
            mint, multisig, NTI_INITIAL_RATE)])
    send_step("initialize-mint", [payer], [
        initialize_mint2_instruction(
            mint, behavior.DECIMALS, payer.pubkey, None,
            behavior.TOKEN_2022_PROGRAM_ID)])
    for step, account, owner in (
            ("initialize-src", src, holder.pubkey),
            ("initialize-dst", dst, dst_owner.pubkey)):
        send_step(step, [payer], [
            initialize_account3_instruction(
                account, mint, owner,
                behavior.TOKEN_2022_PROGRAM_ID)])
    for step, dest, amount in (
            ("mint-src-amount", src, NTI_SRC_AMOUNT),
            ("mint-dst-amount", dst, NTI_DST_AMOUNT_BEFORE)):
        send_step(step, [payer], [(
            token_key,
            [(mint, False, True), (dest, False, True),
             (payer.pubkey, True, False)],
            bytes([7]) + struct.pack("<Q", amount))])
    ata, ata_bump = ata_address(
        ata_owner.pubkey, mint, behavior.TOKEN_2022_PROGRAM_ID)
    ata_rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [NTI_ATA_LEN])
    authority_pubkeys = {
        "multisig": multisig,
        "new_rate_authority": new_authority.pubkey,
        None: None}
    delegate_pubkeys = {"mallory": mallory.pubkey, None: None}

    def modeled_state(model, interest):
        return {
            "multisig": multisig_bytes(MULTISIG_M, members),
            "mint": nontransferable_interest_mint_bytes(
                payer.pubkey,
                authority_pubkeys[model["rate_authority"]],
                model["supply"],
                interest["initialization_timestamp"],
                interest["pre_update_average_rate"],
                interest["last_update_timestamp"],
                model["current_rate"]),
            "src": nontransferable_account_bytes(
                mint, holder.pubkey, model["src_amount"],
                delegate_pubkeys[model["src_delegate"]],
                model["delegated_amount"]),
            "dst": nontransferable_account_bytes(
                mint, dst_owner.pubkey, model["dst_amount"]),
            "ata": nontransferable_account_bytes(
                mint, ata_owner.pubkey, model["ata_amount"],
                ata=True)
                if model["ata_exists"] else None,
        }

    def modeled_lamports(model):
        return {**rents,
                "ata": ata_rent if model["ata_exists"] else 0}

    watched = {"multisig": multisig, "mint": mint, "src": src,
               "dst": dst, "ata": ata}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    addresses = {
        **watched, "holder": holder.pubkey,
        "dst_owner": dst_owner.pubkey,
        "mallory": mallory.pubkey, "payer": payer.pubkey,
        "ata_owner": ata_owner.pubkey,
        "new_rate_authority": new_authority.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    signer_kps = {**member_kps, "holder": holder,
                  "dst_owner": dst_owner, "mallory": mallory,
                  "new_rate_authority": new_authority}
    cases = multisig_nontransferable_interest_cases(addresses)
    pre_model = cases[0][5]
    previous = snapshot()
    interest = interest_config_decode(previous["mint"][1]) or {
        "rate_authority": None,
        "initialization_timestamp": 0,
        "pre_update_average_rate": NTI_INITIAL_RATE,
        "last_update_timestamp": 0,
        "current_rate": NTI_INITIAL_RATE}
    initial_interest = dict(interest)
    pre_state_match = bool(
        interest
        and interest["rate_authority"] == multisig
        and interest["initialization_timestamp"]
        == interest["last_update_timestamp"]
        and interest["pre_update_average_rate"]
        == NTI_INITIAL_RATE
        and interest["current_rate"] == NTI_INITIAL_RATE
        and all(previous[role]
                == (modeled_lamports(pre_model)[role],
                    modeled_state(pre_model, interest)[role])
                for role in watched))
    update_labels = ("update-rate-two-members",
                     "update-rate-by-new-authority")
    interest_after_update = {}
    rows = []
    final_model = pre_model
    for label, instruction, expect_ok, reason, signers, \
            model in cases:
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        decoded = interest_config_decode(after["mint"][1]) \
            or {}
        if label in update_labels and err is None:
            expected_pre = time_weighted_average_rate(
                interest["initialization_timestamp"],
                interest["pre_update_average_rate"],
                interest["last_update_timestamp"],
                interest["current_rate"],
                decoded.get("last_update_timestamp", -1))
            interest_match = bool(
                decoded.get("initialization_timestamp")
                == interest["initialization_timestamp"]
                and decoded.get("last_update_timestamp", -1)
                >= interest["last_update_timestamp"]
                and decoded.get("pre_update_average_rate")
                == expected_pre
                and decoded.get("current_rate")
                == model["current_rate"])
            interest = {
                **interest,
                "pre_update_average_rate": expected_pre,
                "last_update_timestamp":
                    decoded.get("last_update_timestamp", -1),
                "current_rate": model["current_rate"]}
            interest_after_update[label] = dict(interest)
        else:
            interest_match = bool(
                decoded.get("initialization_timestamp")
                == interest["initialization_timestamp"]
                and decoded.get("last_update_timestamp")
                == interest["last_update_timestamp"]
                and decoded.get("pre_update_average_rate")
                == interest["pre_update_average_rate"]
                and decoded.get("current_rate")
                == interest["current_rate"])
        expected = modeled_state(model, interest)
        expected_lamports = modeled_lamports(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == expected_lamports[role]
                for role in watched),
            "interest_match": interest_match,
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
        final_model = model
    final = previous
    first_update = interest_after_update.get(
        "update-rate-two-members", {})
    leg = {
        "note": "pinned Token-2022 bytes preloaded at its "
                "canonical id, as in the token legs; one "
                "226-byte mint carries NonTransferable and "
                "InterestBearingConfig, one 2-of-3 multisig "
                "is the rate authority. Plain and checked "
                "transfers, a delegate transfer, and owner "
                "reassignment are refused while minting, "
                "burning, and revoking still work; "
                "UpdateRate and rotating the rate "
                "authority (SetAuthority type 7) move "
                "only at threshold, the former multisig "
                "is then refused, the new key updates "
                "the rate and clears the authority, and "
                "updating after the clear is refused. "
                "Interest timestamps are read back and "
                "checked monotonic with the pre-update "
                "average recomputed by the time-weighted "
                "formula; every other byte and every "
                "lamport is exact modeled state after "
                "every case. AmountToUiAmount display "
                "amounts, a negative rate, and other "
                "extensions are not exercised; not an "
                "audit",
        "token_program_id": behavior.TOKEN_2022_PROGRAM_ID,
        "multisig_len": MULTISIG_LEN,
        "members": [chain.b58encode(m) for m in members],
        "multisig_account": chain.b58encode(multisig),
        "mint": chain.b58encode(mint),
        "mint_len": NTI_MINT_LEN,
        "account_len": NTI_ACCOUNT_LEN,
        "ata_len": NTI_ATA_LEN,
        "ata_address": chain.b58encode(ata),
        "ata_bump": ata_bump,
        "ata_owner": chain.b58encode(ata_owner.pubkey),
        "src_owner": chain.b58encode(holder.pubkey),
        "dst_owner": chain.b58encode(dst_owner.pubkey),
        "initial_rate": NTI_INITIAL_RATE,
        "updated_rate": NTI_UPDATED_RATE,
        "final_rate": NTI_FINAL_RATE,
        "rate_authority_after": None,
        "new_rate_authority": new_authority.address,
        "initialization_timestamp":
            initial_interest.get("initialization_timestamp"),
        "last_update_timestamp_after_first_update":
            first_update.get("last_update_timestamp"),
        "pre_update_average_rate_after_first_update":
            first_update.get("pre_update_average_rate"),
        "last_update_timestamp_after":
            interest.get("last_update_timestamp"),
        "pre_update_average_rate_after":
            interest.get("pre_update_average_rate"),
        "src_amount_before": NTI_SRC_AMOUNT,
        "dst_amount_before": NTI_DST_AMOUNT_BEFORE,
        "supply_after": final_model["supply"],
        "src_amount_after": final_model["src_amount"],
        "dst_amount_after": final_model["dst_amount"],
        "ata_amount_after": final_model["ata_amount"],
        "mint_tail_hex": final["mint"][1][
            behavior.ACCOUNT_LEN:].hex()
            if final["mint"][1] else None,
        "expected_mint_tail_hex": modeled_state(
            final_model, interest)[
                "mint"][behavior.ACCOUNT_LEN:].hex(),
        "src_tail_hex": final["src"][1][
            behavior.ACCOUNT_LEN:].hex()
            if final["src"][1] else None,
        "expected_src_tail_hex": modeled_state(
            final_model, interest)[
                "src"][behavior.ACCOUNT_LEN:].hex(),
        "ata_tail_hex": final["ata"][1][
            behavior.ACCOUNT_LEN:].hex()
            if final["ata"][1] else None,
        "expected_ata_tail_hex": modeled_state(
            final_model, interest)[
                "ata"][behavior.ACCOUNT_LEN:].hex(),
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "bytes_match": {
            role: final[role][1]
            == modeled_state(final_model, interest)[role]
            for role in watched},
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "mint_decoded": behavior.decode_mint(final["mint"][1]),
        "interest_decoded": {
            **(interest_config_decode(final["mint"][1])
               or {}),
            "rate_authority": None},
        "src_decoded": (behavior.decode_account(
            final["src"][1])
            if final["src"][1] else None),
        "dst_decoded": (behavior.decode_account(
            final["dst"][1])
            if final["dst"][1] else None),
        "ata_decoded": (behavior.decode_account(
            final["ata"][1]) if final["ata"][1] else None),
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"]
                and r["interest_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["actual_ok"])
        and all(leg["bytes_match"].values()))
    return leg


# --- pinned Token-2022 metadata-pointer multisig leg -----------
# The extension legs above left the MetadataPointer and
# TokenMetadata extensions unexercised; this leg puts both
# on one mint, with one 2-of-3 multisig as the pointer
# authority. Layouts and instruction shapes are the SPL
# Token-2022 and token-metadata interfaces' (checked
# against their docs and source, not guessed):
# MetadataPointer is extension type 18 with a 64-byte
# value (authority and metadata address, both
# OptionalNonZeroPubkey, zero for none), TokenMetadata is
# type 19 with a variable-length borsh value (update
# authority OptionalNonZeroPubkey, mint, name, symbol,
# and uri as u32-length-prefixed strings, then the
# additional-metadata vector of string pairs). The
# pointer extension instruction is data [39, 0] plus the
# two OptionalNonZeroPubkeys to initialize (the mint
# alone writable, before InitializeMint2) and [39, 1]
# plus the new metadata address to update (accounts mint
# writable, the pointer authority, then the multisig
# signer accounts); SetAuthority type 12 rotates the
# pointer authority. The token-metadata instructions
# carry 8-byte discriminators, the first eight bytes of
# sha256("spl_token_metadata_interface:<name>") for
# initialize_account, updating_field, remove_key_ix, and
# update_the_authority, followed by borsh data: three
# strings to initialize (accounts metadata writable,
# update authority, mint, mint authority signer), a
# Field enum (0 name, 1 symbol, 2 uri, 3 plus a key
# string) and a value string to update a field, an
# idempotent bool and a key string to remove a key, and
# the new authority as a plain 32-byte
# OptionalNonZeroPubkey to rotate it. The mint starts at
# 234 bytes (base and padding to 165, account type 1,
# the pointer TLV) and is funded at creation with the
# rent-exempt lamports for the largest modeled size,
# because initializing or updating TokenMetadata
# reallocates the mint but moves no lamports; the
# account then grows and shrinks with the modeled
# strings while its lamports never move. The pointer
# update and the type-12 rotation validate the authority
# the multisig way, so both move only at two distinct
# members. The token-metadata update-field, remove-key,
# and update-authority instructions instead require the
# stored update authority account itself to sign, so
# once that authority is rotated to the multisig, two
# members signing beside the unsigned multisig account
# are refused: a multisig cannot fill the TokenMetadata
# update-authority role in the pinned bytes, and the
# metadata is then stuck with that authority. Emit, a
# multisig mint authority initializing the metadata, a
# pointer to a metadata account another program owns,
# and other extensions are not exercised.
MP_MINT_LEN_BEFORE_METADATA = 234
MP_NAME_BEFORE = "Meridian Sample"
MP_NAME_AFTER = "Meridian Sample Token"
MP_SYMBOL_BEFORE = "MRD"
MP_SYMBOL_AFTER = "MRDX"
MP_SYMBOL_FINAL = "MRDZ"
MP_URI_BEFORE = "https://example.com/mrd.json"
MP_URI_AFTER = "https://example.com/m.json"
MP_CUSTOM_KEY = "description"
MP_CUSTOM_BEFORE = "pointer sample"
MP_CUSTOM_AFTER = "updated"


def _borsh_string(value):
    """Borsh string: u32 little-endian length, then the
    UTF-8 bytes. Pure."""
    raw = value.encode()
    return struct.pack("<I", len(raw)) + raw


def token_metadata_discriminator(name):
    """8-byte SPL discriminator of a token-metadata
    instruction: the first eight bytes of
    sha256("spl_token_metadata_interface:<name>").
    Pure."""
    return hashlib.sha256(
        f"spl_token_metadata_interface:{name}"
        .encode()).digest()[:8]


def initialize_metadata_pointer_instruction(
        mint, authority, metadata_address):
    """Initialize MetadataPointer tuple. Pure. Data
    [39, 0] plus the authority and metadata address as
    plain OptionalNonZeroPubkeys (32 bytes each, zero
    for none -- no COption tag); the mint alone,
    writable."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True)],
            bytes([39, 0])
            + (authority or bytes(32))
            + (metadata_address or bytes(32)))


def update_metadata_pointer_instruction(
        mint, authority, signer_accounts, metadata_address,
        authority_signer=False):
    """Update MetadataPointer tuple. Pure. Data [39, 1]
    plus the new metadata address as a plain
    OptionalNonZeroPubkey; accounts are the mint
    writable, the pointer authority, then the multisig
    signer accounts. authority_signer is the
    single-key form."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([39, 1])
            + (metadata_address or bytes(32)))


def initialize_token_metadata_instruction(
        mint, update_authority, mint_authority,
        mint_authority_signer, name, symbol, uri):
    """Initialize TokenMetadata tuple. Pure. The
    initialize_account discriminator plus the name,
    symbol, and uri as borsh strings; accounts are the
    metadata account writable (the mint itself here),
    the update authority, the mint, and the mint
    authority. The pinned processor requires the mint
    authority account itself to sign."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True),
             (update_authority, False, False),
             (mint, False, False),
             (mint_authority, mint_authority_signer, False)],
            token_metadata_discriminator("initialize_account")
            + _borsh_string(name) + _borsh_string(symbol)
            + _borsh_string(uri))


def update_token_metadata_field_instruction(
        mint, authority, field, value,
        authority_signer=False, signer_accounts=()):
    """UpdateField tuple. Pure. The updating_field
    discriminator plus the Field enum (0 name, 1
    symbol, 2 uri, or 3 plus a borsh key string) and
    the value as a borsh string; accounts are the
    metadata account writable and the update authority,
    then any extra signer accounts. The pinned
    processor reads only the first two accounts and
    requires the authority itself to sign, so extra
    multisig signer accounts cannot substitute."""
    tags = {"name": 0, "symbol": 1, "uri": 2}
    if isinstance(field, tuple):
        field_data = bytes([3]) + _borsh_string(field[1])
    else:
        field_data = bytes([tags[field]])
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            token_metadata_discriminator("updating_field")
            + field_data + _borsh_string(value))


def remove_token_metadata_key_instruction(
        mint, authority, key, idempotent,
        authority_signer=False):
    """RemoveKey tuple. Pure. The remove_key_ix
    discriminator plus the idempotent bool byte and
    the key as a borsh string; accounts are the
    metadata account writable and the update
    authority."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True),
             (authority, authority_signer, False)],
            token_metadata_discriminator("remove_key_ix")
            + bytes([1 if idempotent else 0])
            + _borsh_string(key))


def update_token_metadata_authority_instruction(
        mint, authority, new_authority,
        authority_signer=False, signer_accounts=()):
    """UpdateAuthority (token-metadata) tuple. Pure.
    The update_the_authority discriminator plus the
    new authority as a plain OptionalNonZeroPubkey
    (32 bytes, zero for none); accounts are the
    metadata account writable and the current update
    authority, then any extra signer accounts, which
    the pinned processor does not read."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            token_metadata_discriminator(
                "update_the_authority")
            + (new_authority or bytes(32)))


def metadata_pointer_mint_bytes(mint_authority, mint,
                                pointer_authority,
                                metadata_address, metadata):
    """Exact modeled bytes of the metadata-pointer
    mint. Pure. The 82-byte base mint (the payer mint
    authority, no freeze authority, zero supply),
    padding to 165, account type 1, the MetadataPointer
    TLV, and, once initialized, the TokenMetadata TLV
    with its variable-length borsh value. Cleared
    authorities and addresses are the zero pubkey
    slot. metadata is None before initialization, else
    a dict of update_authority, name, symbol, uri, and
    additional (a list of [key, value] pairs)."""
    out = (behavior.encode_mint({
               "initialized": True,
               "decimals": behavior.DECIMALS,
               "supply": 0,
               "mint_authority": mint_authority,
               "freeze_authority": None})
           + bytes(behavior.ACCOUNT_LEN - behavior.MINT_LEN)
           + bytes([1])
           + struct.pack("<HH", 18, 64)
           + (pointer_authority or bytes(32))
           + (metadata_address or bytes(32)))
    if metadata is None:
        return out
    value = ((metadata["update_authority"] or bytes(32))
             + mint
             + _borsh_string(metadata["name"])
             + _borsh_string(metadata["symbol"])
             + _borsh_string(metadata["uri"])
             + struct.pack("<I",
                           len(metadata["additional"]))
             + b"".join(_borsh_string(key)
                        + _borsh_string(val)
                        for key, val
                        in metadata["additional"]))
    return out + struct.pack("<HH", 19, len(value)) + value


def metadata_pointer_decode(data):
    """Decoded MetadataPointer and TokenMetadata fields
    of the leg's mint bytes, or None if the tail is not
    the modeled pointer TLV with an optional metadata
    TLV after it. Pure. Zero pubkey slots decode as
    None; metadata is None before initialization."""
    if not data or len(data) < MP_MINT_LEN_BEFORE_METADATA:
        return None
    if data[165] != 1:
        return None
    if struct.unpack_from("<HH", data, 166) != (18, 64):
        return None
    pointer_authority = data[170:202]
    metadata_address = data[202:234]
    decoded = {
        "pointer_authority": (
            None if pointer_authority == bytes(32)
            else pointer_authority),
        "metadata_address": (
            None if metadata_address == bytes(32)
            else metadata_address),
        "metadata": None}
    if len(data) == MP_MINT_LEN_BEFORE_METADATA:
        return decoded
    if struct.unpack_from("<HH", data, 234)[0] != 19:
        return None
    value_len = struct.unpack_from("<H", data, 236)[0]
    value = data[238:]
    if len(value) != value_len or len(value) < 64:
        return None
    pos = 64
    strings = []
    for _ in range(3):
        if pos + 4 > len(value):
            return None
        size = struct.unpack_from("<I", value, pos)[0]
        pos += 4
        if pos + size > len(value):
            return None
        strings.append(value[pos:pos + size].decode())
        pos += size
    if pos + 4 > len(value):
        return None
    count = struct.unpack_from("<I", value, pos)[0]
    pos += 4
    additional = []
    for _ in range(count):
        pair = []
        for _ in range(2):
            if pos + 4 > len(value):
                return None
            size = struct.unpack_from(
                "<I", value, pos)[0]
            pos += 4
            if pos + size > len(value):
                return None
            pair.append(value[pos:pos + size].decode())
            pos += size
        additional.append(pair)
    if pos != len(value):
        return None
    update_authority = value[:32]
    decoded["metadata"] = {
        "update_authority": (
            None if update_authority == bytes(32)
            else update_authority),
        "mint": value[32:64],
        "name": strings[0], "symbol": strings[1],
        "uri": strings[2], "additional": additional}
    return decoded


def multisig_metadata_pointer_cases(addresses):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. addresses carries member_a..c,
    mallory, holder, new_pointer_authority,
    new_metadata_authority, multisig, mint, external,
    and payer. The multisig is already initialized
    2-of-3 and is the pointer authority, the pointer
    already aims at the mint itself, the payer is mint
    authority, and no TokenMetadata exists yet. Model
    is the exact state after the case: which role holds
    the pointer authority (None once cleared), which
    role the pointer aims at (None once cleared), and
    the metadata (None before initialization, else its
    update-authority role, name, symbol, uri, and
    additional pairs). Each refusal differs from a
    succeeding instruction in one respect -- threshold,
    repetition, signer set, authority account, the
    authority not signing itself, or the extension
    already being initialized. The payer-signed
    initialize case names no extra signers: the fee
    payer is the mint authority."""
    a, b, c = (addresses[role] for role in
               ("member_a", "member_b", "member_c"))
    multisig, mint = addresses["multisig"], addresses["mint"]
    external, payer = addresses["external"], addresses["payer"]
    holder, mallory = addresses["holder"], addresses["mallory"]
    new_pointer = addresses["new_pointer_authority"]
    new_metadata = addresses["new_metadata_authority"]

    def metadata(authority, name=MP_NAME_BEFORE,
                 symbol=MP_SYMBOL_BEFORE, uri=MP_URI_BEFORE,
                 additional=()):
        return {"update_authority": authority, "name": name,
                "symbol": symbol, "uri": uri,
                "additional": [list(pair)
                               for pair in additional]}

    def state(pointer_authority, metadata_address, meta):
        return {"pointer_authority": pointer_authority,
                "metadata_address": metadata_address,
                "metadata": meta}

    before = state("multisig", "mint", None)
    live = state("multisig", "mint", metadata("holder"))
    named = state("multisig", "mint", metadata(
        "holder", name=MP_NAME_AFTER))
    symboled = state("multisig", "mint", metadata(
        "holder", name=MP_NAME_AFTER,
        symbol=MP_SYMBOL_AFTER))
    uried = state("multisig", "mint", metadata(
        "holder", name=MP_NAME_AFTER,
        symbol=MP_SYMBOL_AFTER, uri=MP_URI_AFTER))
    custom = state("multisig", "mint", metadata(
        "holder", name=MP_NAME_AFTER,
        symbol=MP_SYMBOL_AFTER, uri=MP_URI_AFTER,
        additional=[(MP_CUSTOM_KEY, MP_CUSTOM_BEFORE)]))
    custom_again = state("multisig", "mint", metadata(
        "holder", name=MP_NAME_AFTER,
        symbol=MP_SYMBOL_AFTER, uri=MP_URI_AFTER,
        additional=[(MP_CUSTOM_KEY, MP_CUSTOM_AFTER)]))
    removed = state("multisig", "mint", metadata(
        "holder", name=MP_NAME_AFTER,
        symbol=MP_SYMBOL_AFTER, uri=MP_URI_AFTER))
    pointed_out = {**removed, "metadata_address": "external"}
    pointed_none = {**removed, "metadata_address": None}
    rotated_pointer = {**removed,
                       "pointer_authority":
                           "new_pointer_authority"}
    new_pointed_out = {**rotated_pointer,
                       "metadata_address": "external"}
    cleared_pointer = {**rotated_pointer,
                       "pointer_authority": None}
    metadata_rotated = state(None, "mint", metadata(
        "new_metadata_authority", name=MP_NAME_AFTER,
        symbol=MP_SYMBOL_AFTER, uri=MP_URI_AFTER))
    symbol_final = state(None, "mint", metadata(
        "new_metadata_authority", name=MP_NAME_AFTER,
        symbol=MP_SYMBOL_FINAL, uri=MP_URI_AFTER))
    metadata_multisig = state(None, "mint", metadata(
        "multisig", name=MP_NAME_AFTER,
        symbol=MP_SYMBOL_FINAL, uri=MP_URI_AFTER))

    def pointer_update(authority, signer_accounts, address,
                       authority_signer=False):
        return update_metadata_pointer_instruction(
            mint, authority, signer_accounts, address,
            authority_signer)

    def pointer_rotate(authority, signer_accounts,
                       new_authority, authority_signer=False):
        return multisig_set_authority_instruction(
            mint, authority, signer_accounts, 12,
            new_authority, behavior.TOKEN_2022_PROGRAM_ID,
            authority_signer=authority_signer)

    def field(authority, field_name, value,
              authority_signer=False, signer_accounts=()):
        return update_token_metadata_field_instruction(
            mint, authority, field_name, value,
            authority_signer, signer_accounts)

    def metadata_rotate(authority, new_authority,
                        authority_signer=False,
                        signer_accounts=()):
        return update_token_metadata_authority_instruction(
            mint, authority, new_authority,
            authority_signer, signer_accounts)

    threshold = "one member is below the 2-of-3 threshold"
    duplicate = ("one member listed twice is still one "
                 "distinct member")
    nonmember = ("a nonmember signature does not count "
                 "toward the threshold")
    return [
        ("reinitialize-metadata-pointer",
         initialize_metadata_pointer_instruction(
             mint, mallory, external),
         False, "the metadata pointer cannot be "
                "initialized after the mint", (), before),
        ("initialize-token-metadata-unsigned-mint-authority",
         initialize_token_metadata_instruction(
             mint, holder, mallory, False,
             MP_NAME_BEFORE, MP_SYMBOL_BEFORE,
             MP_URI_BEFORE),
         False, "the mint authority account does not "
                "sign", (), before),
        ("initialize-token-metadata-wrong-mint-authority",
         initialize_token_metadata_instruction(
             mint, holder, mallory, True,
             MP_NAME_BEFORE, MP_SYMBOL_BEFORE,
             MP_URI_BEFORE),
         False, "the signer is not the mint authority",
         ("mallory",), before),
        ("initialize-token-metadata",
         initialize_token_metadata_instruction(
             mint, holder, payer, True,
             MP_NAME_BEFORE, MP_SYMBOL_BEFORE,
             MP_URI_BEFORE),
         True, None, (), live),
        ("reinitialize-token-metadata",
         initialize_token_metadata_instruction(
             mint, mallory, payer, True,
             MP_NAME_BEFORE, MP_SYMBOL_BEFORE,
             MP_URI_BEFORE),
         False, "the token metadata is already "
                "initialized", (), live),
        ("update-field-name-unsigned-authority",
         field(holder, "name", MP_NAME_AFTER),
         False, "the update authority account does not "
                "sign", (), live),
        ("update-field-name-wrong-authority",
         field(mallory, "name", MP_NAME_AFTER,
               authority_signer=True),
         False, "the signer is not the metadata update "
                "authority", ("mallory",), live),
        ("update-field-name",
         field(holder, "name", MP_NAME_AFTER,
               authority_signer=True),
         True, None, ("holder",), named),
        ("update-field-symbol",
         field(holder, "symbol", MP_SYMBOL_AFTER,
               authority_signer=True),
         True, None, ("holder",), symboled),
        ("update-field-uri",
         field(holder, "uri", MP_URI_AFTER,
               authority_signer=True),
         True, None, ("holder",), uried),
        ("update-field-custom-key",
         field(holder, ("key", MP_CUSTOM_KEY),
               MP_CUSTOM_BEFORE, authority_signer=True),
         True, None, ("holder",), custom),
        ("update-field-custom-key-again",
         field(holder, ("key", MP_CUSTOM_KEY),
               MP_CUSTOM_AFTER, authority_signer=True),
         True, None, ("holder",), custom_again),
        ("remove-key-missing",
         remove_token_metadata_key_instruction(
             mint, holder, "missing", False,
             authority_signer=True),
         False, "the key is not in the additional "
                "metadata", ("holder",), custom_again),
        ("remove-key",
         remove_token_metadata_key_instruction(
             mint, holder, MP_CUSTOM_KEY, False,
             authority_signer=True),
         True, None, ("holder",), removed),
        ("remove-key-idempotent",
         remove_token_metadata_key_instruction(
             mint, holder, MP_CUSTOM_KEY, True,
             authority_signer=True),
         True, None, ("holder",), removed),
        ("update-pointer-one-member",
         pointer_update(multisig, [(a, True)], external),
         False, threshold, ("member_a",), removed),
        ("update-pointer-duplicate-member",
         pointer_update(multisig, [(a, True), (a, True)],
                        external),
         False, duplicate, ("member_a",), removed),
        ("update-pointer-member-and-nonmember",
         pointer_update(multisig,
                        [(a, True), (mallory, True)],
                        external),
         False, nonmember, ("member_a", "mallory"),
         removed),
        ("update-pointer-wrong-authority",
         pointer_update(mallory, [], external,
                        authority_signer=True),
         False, "the signer is not the pointer "
                "authority", ("mallory",), removed),
        ("update-pointer-two-members",
         pointer_update(multisig, [(a, True), (b, True)],
                        external),
         True, None, ("member_a", "member_b"),
         pointed_out),
        ("update-pointer-clear-address-two-members",
         pointer_update(multisig, [(b, True), (c, True)],
                        None),
         True, None, ("member_b", "member_c"),
         pointed_none),
        ("update-pointer-restore-mint-two-members",
         pointer_update(multisig, [(a, True), (c, True)],
                        mint),
         True, None, ("member_a", "member_c"), removed),
        ("rotate-pointer-authority-one-member",
         pointer_rotate(multisig, [(c, True)], new_pointer),
         False, threshold, ("member_c",), removed),
        ("rotate-pointer-authority-duplicate-member",
         pointer_rotate(multisig, [(c, True), (c, True)],
                        new_pointer),
         False, duplicate, ("member_c",), removed),
        ("rotate-pointer-authority-member-and-nonmember",
         pointer_rotate(multisig,
                        [(c, True), (mallory, True)],
                        new_pointer),
         False, nonmember, ("member_c", "mallory"),
         removed),
        ("rotate-pointer-authority-wrong-authority",
         pointer_rotate(mallory, [], new_pointer,
                        authority_signer=True),
         False, "the signer is not the pointer "
                "authority", ("mallory",), removed),
        ("rotate-pointer-authority-two-members",
         pointer_rotate(multisig, [(b, True), (c, True)],
                        new_pointer),
         True, None, ("member_b", "member_c"),
         rotated_pointer),
        ("update-pointer-by-former-multisig",
         pointer_update(multisig, [(a, True), (b, True)],
                        external),
         False, "the multisig is no longer the pointer "
                "authority", ("member_a", "member_b"),
         rotated_pointer),
        ("update-pointer-by-new-authority",
         pointer_update(new_pointer, [], external,
                        authority_signer=True),
         True, None, ("new_pointer_authority",),
         new_pointed_out),
        ("update-pointer-back-by-new-authority",
         pointer_update(new_pointer, [], mint,
                        authority_signer=True),
         True, None, ("new_pointer_authority",),
         rotated_pointer),
        ("clear-pointer-authority",
         pointer_rotate(new_pointer, [], None,
                        authority_signer=True),
         True, None, ("new_pointer_authority",),
         cleared_pointer),
        ("update-pointer-after-clear",
         pointer_update(new_pointer, [], external,
                        authority_signer=True),
         False, "the pointer authority is cleared, so "
                "the pointer is locked",
         ("new_pointer_authority",), cleared_pointer),
        ("rotate-pointer-authority-after-clear",
         pointer_rotate(new_pointer, [], mallory,
                        authority_signer=True),
         False, "the pointer authority is cleared, so "
                "it cannot be rotated back",
         ("new_pointer_authority",), cleared_pointer),
        ("update-metadata-authority-unsigned",
         metadata_rotate(holder, new_metadata),
         False, "the update authority account does not "
                "sign", (), cleared_pointer),
        ("update-metadata-authority-wrong-authority",
         metadata_rotate(mallory, new_metadata,
                         authority_signer=True),
         False, "the signer is not the metadata update "
                "authority", ("mallory",),
         cleared_pointer),
        ("update-metadata-authority-to-new-key",
         metadata_rotate(holder, new_metadata,
                         authority_signer=True),
         True, None, ("holder",), metadata_rotated),
        ("update-field-by-former-authority",
         field(holder, "symbol", MP_SYMBOL_FINAL,
               authority_signer=True),
         False, "the former update authority cannot "
                "update fields", ("holder",),
         metadata_rotated),
        ("update-field-symbol-by-new-authority",
         field(new_metadata, "symbol", MP_SYMBOL_FINAL,
               authority_signer=True),
         True, None, ("new_metadata_authority",),
         symbol_final),
        ("update-metadata-authority-to-multisig",
         metadata_rotate(new_metadata, multisig,
                         authority_signer=True),
         True, None, ("new_metadata_authority",),
         metadata_multisig),
        ("update-field-by-multisig-two-members",
         field(multisig, "name", MP_NAME_BEFORE,
               signer_accounts=[(a, True), (b, True)]),
         False, "the metadata update authority must "
                "sign itself; two members beside the "
                "unsigned multisig do not count",
         ("member_a", "member_b"), metadata_multisig),
        ("update-metadata-authority-by-multisig-two-members",
         metadata_rotate(
             multisig, holder,
             signer_accounts=[(a, True), (b, True)]),
         False, "the metadata update authority must "
                "sign itself, so the multisig cannot "
                "rotate it back either",
         ("member_a", "member_b"), metadata_multisig),
        ("update-field-by-former-new-authority",
         field(new_metadata, "name", MP_NAME_BEFORE,
               authority_signer=True),
         False, "the former update authority cannot "
                "update fields",
         ("new_metadata_authority",),
         metadata_multisig),
    ]


def _multisig_metadata_pointer_leg(url, payer):
    """Token-2022 MetadataPointer and TokenMetadata
    under a 2-of-3 multisig pointer authority.

    Setup creates and initializes the multisig, creates
    the 234-byte mint funded with the rent-exempt
    lamports for the largest modeled metadata size,
    initializes MetadataPointer naming the multisig as
    authority and the mint itself as the metadata
    address before InitializeMint2 (the validator payer
    is mint authority, no freeze authority). The
    multisig_metadata_pointer_cases sequence then runs
    as signed transactions with the validator payer as
    fee payer; bytes and lamports of the multisig, the
    mint, and the external pointer target (never
    created) are read back after every case and
    compared to the exact modeled state, refusals
    included, so the mint's growth and shrinkage with
    the metadata strings and its unmoving lamports are
    checked case by case. Genesis preload of the
    pinned Token-2022 bytes, as in the other legs; not
    an audit."""
    token_key = chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID)
    system_key = chain.b58decode(SYSTEM_PROGRAM)

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-metadata-pointer-"
            f"{name}".encode()).digest())

    member_kps = {role: throwaway(role.replace("_", "-"))
                  for role in ("member_a", "member_b",
                               "member_c")}
    holder = throwaway("holder")
    mallory = throwaway("mallory")
    new_pointer = throwaway("new-pointer-authority")
    new_metadata = throwaway("new-metadata-authority")
    external = throwaway("external")
    account_kps = {
        role: throwaway(role.replace("_", "-"))
        for role in ("multisig", "mint")}
    multisig = account_kps["multisig"].pubkey
    mint = account_kps["mint"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    addresses = {
        "multisig": multisig, "mint": mint,
        "external": external.pubkey, "holder": holder.pubkey,
        "mallory": mallory.pubkey, "payer": payer.pubkey,
        "new_pointer_authority": new_pointer.pubkey,
        "new_metadata_authority": new_metadata.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    role_pubkeys = {**addresses, None: None}

    def modeled_mint(model):
        meta = model["metadata"]
        return metadata_pointer_mint_bytes(
            payer.pubkey, mint,
            role_pubkeys[model["pointer_authority"]],
            role_pubkeys[model["metadata_address"]],
            None if meta is None else {
                **meta,
                "update_authority":
                    role_pubkeys[meta["update_authority"]]})

    cases = multisig_metadata_pointer_cases(addresses)
    pre_model = cases[0][5]
    mint_len_max = max(
        len(modeled_mint(model))
        for _l, _i, _o, _r, _s, model in cases)
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    multisig_rent = _rpc(
        url, "getMinimumBalanceForRentExemption",
        [MULTISIG_LEN])
    mint_lamports = _rpc(
        url, "getMinimumBalanceForRentExemption",
        [mint_len_max])
    for role, space, lamports in (
            ("multisig", MULTISIG_LEN, multisig_rent),
            ("mint", MP_MINT_LEN_BEFORE_METADATA,
             mint_lamports)):
        kp = account_kps[role]
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, lamports, space)
            + token_key)])
    send_step("initialize-multisig", [payer], [
        initialize_multisig_instruction(
            multisig, members, MULTISIG_M,
            behavior.TOKEN_2022_PROGRAM_ID)])
    send_step("initialize-metadata-pointer", [payer], [
        initialize_metadata_pointer_instruction(
            mint, multisig, mint)])
    send_step("initialize-mint", [payer], [
        initialize_mint2_instruction(
            mint, behavior.DECIMALS, payer.pubkey, None,
            behavior.TOKEN_2022_PROGRAM_ID)])

    def modeled_state(model):
        return {
            "multisig": multisig_bytes(MULTISIG_M, members),
            "mint": modeled_mint(model),
            "external": None,
        }

    def modeled_lamports(model):
        return {"multisig": multisig_rent,
                "mint": mint_lamports, "external": 0}

    watched = {"multisig": multisig, "mint": mint,
               "external": external.pubkey}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    signer_kps = {**member_kps, "holder": holder,
                  "mallory": mallory,
                  "new_pointer_authority": new_pointer,
                  "new_metadata_authority": new_metadata}
    previous = snapshot()
    pre_state_match = all(
        previous[role]
        == (modeled_lamports(pre_model)[role],
            modeled_state(pre_model)[role])
        for role in watched)
    rows = []
    final_model = pre_model
    for label, instruction, expect_ok, reason, signers, \
            model in cases:
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        expected_lamports = modeled_lamports(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == expected_lamports[role]
                for role in watched),
            "mint_len": len(expected["mint"]),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
        final_model = model
    final = previous
    decoded = metadata_pointer_decode(final["mint"][1]) or {}
    meta = decoded.get("metadata") or {}

    def b58_or_none(pubkey):
        return (None if pubkey is None
                else chain.b58encode(pubkey))

    leg = {
        "note": "pinned Token-2022 bytes preloaded at its "
                "canonical id, as in the token legs; one "
                "mint carries MetadataPointer (2-of-3 "
                "multisig authority, pointing at the "
                "mint itself) and, after initialization, "
                "TokenMetadata. Updating the pointer and "
                "rotating its authority (SetAuthority "
                "type 12) move only at two distinct "
                "members; the former multisig is then "
                "refused, the new key updates the "
                "pointer and clears its authority, and "
                "updating after the clear is refused. "
                "Metadata name, symbol, uri, and a "
                "custom key update and remove under a "
                "single-key update authority, the mint "
                "growing and shrinking with the strings "
                "while its lamports never move. Once "
                "the metadata update authority is "
                "rotated to the multisig, two members "
                "signing beside the unsigned multisig "
                "account are refused on both update "
                "field and update authority: the "
                "pinned processor requires that "
                "authority account itself to sign, so "
                "a multisig cannot fill the role. Emit, "
                "a multisig mint authority initializing "
                "the metadata, and other extensions "
                "are not exercised; not an audit",
        "token_program_id": behavior.TOKEN_2022_PROGRAM_ID,
        "multisig_len": MULTISIG_LEN,
        "members": [chain.b58encode(m) for m in members],
        "multisig_account": chain.b58encode(multisig),
        "mint": chain.b58encode(mint),
        "mint_len_before_metadata":
            MP_MINT_LEN_BEFORE_METADATA,
        "mint_len_max": mint_len_max,
        "mint_len_after": len(final["mint"][1] or b""),
        "mint_lamports": mint_lamports,
        "external_address": external.address,
        "pointer_authority_after": b58_or_none(
            decoded.get("pointer_authority")),
        "metadata_address_after": b58_or_none(
            decoded.get("metadata_address")),
        "metadata_update_authority_after": b58_or_none(
            meta.get("update_authority")),
        "name_after": meta.get("name"),
        "symbol_after": meta.get("symbol"),
        "uri_after": meta.get("uri"),
        "additional_after": meta.get("additional"),
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "bytes_match": {
            role: final[role][1]
            == modeled_state(final_model)[role]
            for role in watched},
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "mint_decoded": behavior.decode_mint(final["mint"][1]),
        "metadata_decoded": {
            "pointer_authority": b58_or_none(
                decoded.get("pointer_authority")),
            "metadata_address": b58_or_none(
                decoded.get("metadata_address")),
            "update_authority": b58_or_none(
                meta.get("update_authority")),
            "mint": b58_or_none(meta.get("mint")),
            "name": meta.get("name"),
            "symbol": meta.get("symbol"),
            "uri": meta.get("uri"),
            "additional": meta.get("additional")},
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["actual_ok"])
        and all(leg["bytes_match"].values()))
    return leg


# --- pinned Token-2022 group/member multisig leg ---------------
# The extension legs above left the GroupPointer, TokenGroup,
# GroupMemberPointer, and TokenGroupMember extensions
# unexercised; this leg puts GroupPointer and TokenGroup on
# one mint and GroupMemberPointer and TokenGroupMember on
# two member mints (a third member mint carries only the
# pointer), with one 2-of-3 multisig as every pointer
# authority and, by the end, as the group update
# authority. Layouts and
# instruction shapes are the SPL Token-2022 and token-group
# interfaces' (checked against their docs and source, not
# guessed): GroupPointer is extension type 20 and
# GroupMemberPointer type 22, each a 64-byte value (authority
# and pointed-at address, both OptionalNonZeroPubkey, zero
# for none); TokenGroup is type 21 with an 80-byte value
# (update authority OptionalNonZeroPubkey, mint, size and
# max_size as u64); TokenGroupMember is type 23 with a
# 72-byte value (mint, group, member_number as u64). The
# pointer instructions are data [40, 0] / [41, 0] plus the
# two OptionalNonZeroPubkeys to initialize (the mint alone
# writable, before InitializeMint2) and [40, 1] / [41, 1]
# plus the new address to update (accounts mint writable,
# the pointer authority, then the multisig signer accounts);
# SetAuthority types 13 and 14 rotate the two pointer
# authorities. The token-group instructions carry 8-byte
# discriminators, the first eight bytes of
# sha256("spl_token_group_interface:<name>") for
# initialize_token_group, update_group_max_size,
# update_authority, and initialize_member -- the names are
# the interface's, asymmetric as written. InitializeGroup
# data is the update authority as a plain
# OptionalNonZeroPubkey plus max_size as u64 (accounts group
# writable, mint, mint authority signer); UpdateGroupMaxSize
# data is max_size as u64 and UpdateGroupAuthority data the
# new authority as a plain OptionalNonZeroPubkey (accounts
# group writable, the update authority, then the multisig
# signer accounts); InitializeMember is the discriminator
# alone (accounts member writable, member mint, member mint
# authority signer, group writable, group update authority,
# then the multisig signer accounts). The mints start at 234
# bytes (base and padding to 165, account type 1, the
# pointer TLV) and are funded at creation with the
# rent-exempt lamports for their final sizes, because
# initializing TokenGroup or TokenGroupMember reallocates
# the mint but moves no lamports. The two pointer
# authorities validate the multisig way, so updating each
# pointer and rotating its authority move only at two
# distinct members. The group update authority does not:
# like the token-metadata update authority, the pinned
# processor requires that authority account itself to
# sign, so once it is rotated to the multisig, two members
# signing beside the unsigned multisig account are refused
# on initializing a member, updating max_size, and
# rotating the authority: a multisig cannot fill the
# TokenGroup update-authority role in the pinned bytes,
# and the group is then stuck with that authority. The
# group therefore starts under a single-key update
# authority, which initializes two members (the second
# after a cap refusal and a max_size raise), rotates
# between single keys, and only then rotates to the
# multisig for the refusal battery. The token-group interface has no
# remove-member instruction -- its four instructions are the
# ones above -- so a member, once initialized, cannot be
# removed and the group size only grows; that absence is
# labelled here rather than exercised. A pointer to a group
# or member account another program owns, a multisig mint
# authority initializing the group or a member, and other
# extensions are not exercised.
GM_MINT_LEN_BEFORE_GROUP = 234
GM_GROUP_MINT_LEN_AFTER = 318
GM_MEMBER_MINT_LEN_AFTER = 310
GM_MAX_SIZE_BEFORE = 1
GM_MAX_SIZE_AFTER = 2
GM_MAX_SIZE_FINAL = 3


def token_group_discriminator(name):
    """8-byte SPL discriminator of a token-group
    instruction: the first eight bytes of
    sha256("spl_token_group_interface:<name>"). Pure."""
    return hashlib.sha256(
        f"spl_token_group_interface:{name}"
        .encode()).digest()[:8]


def initialize_group_pointer_instruction(
        mint, authority, group_address):
    """Initialize GroupPointer tuple. Pure. Data
    [40, 0] plus the authority and group address as
    plain OptionalNonZeroPubkeys (32 bytes each, zero
    for none -- no COption tag); the mint alone,
    writable."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True)],
            bytes([40, 0])
            + (authority or bytes(32))
            + (group_address or bytes(32)))


def update_group_pointer_instruction(
        mint, authority, signer_accounts, group_address,
        authority_signer=False):
    """Update GroupPointer tuple. Pure. Data [40, 1]
    plus the new group address as a plain
    OptionalNonZeroPubkey; accounts are the mint
    writable, the pointer authority, then the multisig
    signer accounts. authority_signer is the
    single-key form."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([40, 1])
            + (group_address or bytes(32)))


def initialize_group_member_pointer_instruction(
        mint, authority, member_address):
    """Initialize GroupMemberPointer tuple. Pure. Data
    [41, 0] plus the authority and member address as
    plain OptionalNonZeroPubkeys; the mint alone,
    writable."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True)],
            bytes([41, 0])
            + (authority or bytes(32))
            + (member_address or bytes(32)))


def update_group_member_pointer_instruction(
        mint, authority, signer_accounts, member_address,
        authority_signer=False):
    """Update GroupMemberPointer tuple. Pure. Data
    [41, 1] plus the new member address as a plain
    OptionalNonZeroPubkey; accounts are the mint
    writable, the pointer authority, then the multisig
    signer accounts. authority_signer is the
    single-key form."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(mint, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            bytes([41, 1])
            + (member_address or bytes(32)))


def initialize_token_group_instruction(
        group, mint, mint_authority, mint_authority_signer,
        update_authority, max_size):
    """InitializeGroup tuple. Pure. The
    initialize_token_group discriminator plus the
    update authority as a plain OptionalNonZeroPubkey
    and max_size as u64; accounts are the group
    writable (the mint itself here), the mint, and the
    mint authority."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(group, False, True),
             (mint, False, False),
             (mint_authority, mint_authority_signer, False)],
            token_group_discriminator(
                "initialize_token_group")
            + (update_authority or bytes(32))
            + struct.pack("<Q", max_size))


def update_token_group_max_size_instruction(
        group, authority, signer_accounts, max_size,
        authority_signer=False):
    """UpdateGroupMaxSize tuple. Pure. The
    update_group_max_size discriminator plus max_size
    as u64; accounts are the group writable, the group
    update authority, then the multisig signer
    accounts. authority_signer is the single-key
    form."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(group, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            token_group_discriminator(
                "update_group_max_size")
            + struct.pack("<Q", max_size))


def update_token_group_authority_instruction(
        group, authority, signer_accounts, new_authority,
        authority_signer=False):
    """UpdateGroupAuthority tuple. Pure. The
    update_authority discriminator plus the new
    authority as a plain OptionalNonZeroPubkey (zero
    clears it); accounts are the group writable, the
    current group update authority, then the multisig
    signer accounts. authority_signer is the
    single-key form."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(group, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            token_group_discriminator("update_authority")
            + (new_authority or bytes(32)))


def initialize_token_group_member_instruction(
        member, member_mint, mint_authority,
        mint_authority_signer, group,
        group_update_authority, signer_accounts=(),
        group_authority_signer=False):
    """InitializeMember tuple. Pure. The
    initialize_member discriminator alone; accounts are
    the member writable (the member mint itself here),
    the member mint, the member mint authority, the
    group writable, the group update authority, then
    the multisig signer accounts for the group update
    authority. group_authority_signer is the
    single-key form."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(member, False, True),
             (member_mint, False, False),
             (mint_authority, mint_authority_signer, False),
             (group, False, True),
             (group_update_authority,
              group_authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            token_group_discriminator("initialize_member"))


def _pointer_mint_bytes(mint_authority, pointer_type,
                        pointer_authority, pointed_address,
                        tail_type, tail_value):
    """Exact modeled bytes of a pointer mint with an
    optional second TLV. Pure."""
    out = (behavior.encode_mint({
               "initialized": True,
               "decimals": behavior.DECIMALS,
               "supply": 0,
               "mint_authority": mint_authority,
               "freeze_authority": None})
           + bytes(behavior.ACCOUNT_LEN - behavior.MINT_LEN)
           + bytes([1])
           + struct.pack("<HH", pointer_type, 64)
           + (pointer_authority or bytes(32))
           + (pointed_address or bytes(32)))
    if tail_value is None:
        return out
    return (out + struct.pack("<HH", tail_type,
                              len(tail_value))
            + tail_value)


def group_mint_bytes(mint_authority, group_mint,
                     pointer_authority, group_address,
                     group):
    """Exact modeled bytes of the group mint. Pure.
    GroupPointer TLV type 20, then, once initialized,
    the TokenGroup TLV type 21 (update authority, the
    mint itself, size and max_size as u64). group is
    None before initialization, else a dict of
    update_authority, size, and max_size. Cleared
    authorities and addresses are the zero pubkey
    slot."""
    tail = None
    if group is not None:
        tail = ((group["update_authority"] or bytes(32))
                + group_mint
                + struct.pack("<QQ", group["size"],
                              group["max_size"]))
    return _pointer_mint_bytes(
        mint_authority, 20, pointer_authority,
        group_address, 21, tail)


def member_mint_bytes(mint_authority, member_mint,
                      group_mint, pointer_authority,
                      member_address, member):
    """Exact modeled bytes of a member mint. Pure.
    GroupMemberPointer TLV type 22, then, once
    initialized, the TokenGroupMember TLV type 23
    (the member mint itself, the group mint, and
    member_number as u64). member is None before
    initialization, else a dict of member_number."""
    tail = None
    if member is not None:
        tail = (member_mint + group_mint
                + struct.pack("<Q",
                              member["member_number"]))
    return _pointer_mint_bytes(
        mint_authority, 22, pointer_authority,
        member_address, 23, tail)


def _pointer_mint_decode(data, pointer_type, tail_type,
                         tail_len):
    """(pointer authority, pointed address, tail value
    or None) of a modeled pointer mint, or None if
    the tail is not the modeled pointer TLV with an
    optional second TLV after it. Pure. Zero pubkey
    slots decode as None."""
    if not data or len(data) < GM_MINT_LEN_BEFORE_GROUP:
        return None
    if data[165] != 1:
        return None
    if struct.unpack_from("<HH", data, 166) != (
            pointer_type, 64):
        return None
    authority = data[170:202]
    address = data[202:234]
    decoded = (
        None if authority == bytes(32) else authority,
        None if address == bytes(32) else address)
    if len(data) == GM_MINT_LEN_BEFORE_GROUP:
        return (*decoded, None)
    if struct.unpack_from("<HH", data, 234) != (
            tail_type, tail_len):
        return None
    value = data[238:]
    if len(value) != tail_len:
        return None
    return (*decoded, value)


def group_mint_decode(data):
    """Decoded GroupPointer and TokenGroup fields of
    the leg's group mint bytes, or None if not the
    modeled shape. Pure; group is None before
    initialization."""
    parsed = _pointer_mint_decode(data, 20, 21, 80)
    if parsed is None:
        return None
    authority, address, value = parsed
    group = None
    if value is not None:
        update_authority = value[:32]
        size, max_size = struct.unpack_from(
            "<QQ", value, 64)
        group = {
            "update_authority": (
                None if update_authority == bytes(32)
                else update_authority),
            "mint": value[32:64],
            "size": size, "max_size": max_size}
    return {"pointer_authority": authority,
            "group_address": address, "group": group}


def member_mint_decode(data):
    """Decoded GroupMemberPointer and TokenGroupMember
    fields of a leg member mint's bytes, or None if
    not the modeled shape. Pure; member is None
    before initialization."""
    parsed = _pointer_mint_decode(data, 22, 23, 72)
    if parsed is None:
        return None
    authority, address, value = parsed
    member = None
    if value is not None:
        member = {
            "mint": value[:32], "group": value[32:64],
            "member_number": struct.unpack_from(
                "<Q", value, 64)[0]}
    return {"pointer_authority": authority,
            "member_address": address, "member": member}


def multisig_group_member_cases(addresses):
    """(label, instruction, expect_ok, reason, signers,
    model) rows. Pure. addresses carries member_a..c,
    mallory, holder, new_pointer_authority,
    new_group_authority, multisig, group_mint,
    member_mint, member2_mint, member3_mint,
    external, and payer.
    The multisig is already initialized 2-of-3 and is
    both pointer authorities, each pointer already
    aims at its own mint, the payer is every mint's
    mint authority, and no TokenGroup or
    TokenGroupMember exists yet. The group is
    initialized under the single-key holder as update
    authority so the member and max-size paths run,
    then that authority rotates to the multisig and
    the multisig battery runs: the pinned processor
    requires the group update authority account itself
    to sign, so one member, a duplicate, a member plus
    a nonmember, and two distinct members beside the
    unsigned multisig are all refused, and the group
    is then stuck with that authority. Model is the
    exact state after the case: each pointer authority
    and pointed-at address as a role (None once
    cleared), the group (None before initialization,
    else its update-authority role, size, and
    max_size), and each member (None before
    initialization, else its member_number). Each
    refusal differs from a succeeding instruction in
    one respect -- threshold, repetition, signer set,
    authority account, the authority not signing
    itself, the cap, a max_size below the current
    size, or the extension already being initialized.
    The payer-signed initialize cases name no extra
    signers: the fee payer is the mint authority."""
    a, b, c = (addresses[role] for role in
               ("member_a", "member_b", "member_c"))
    multisig = addresses["multisig"]
    group_mint = addresses["group_mint"]
    member_mint = addresses["member_mint"]
    member2_mint = addresses["member2_mint"]
    member3_mint = addresses["member3_mint"]
    external, payer = addresses["external"], addresses["payer"]
    holder, mallory = addresses["holder"], addresses["mallory"]
    new_pointer = addresses["new_pointer_authority"]
    new_group = addresses["new_group_authority"]

    def group(authority, size, max_size):
        return {"update_authority": authority,
                "size": size, "max_size": max_size}

    def state(group_pointer_authority="multisig",
              group_address="group_mint", group_value=None,
              member_pointer_authority="multisig",
              member_address="member_mint",
              member_value=None,
              member2_pointer_authority="multisig",
              member2_address="member2_mint",
              member2_value=None,
              member3_pointer_authority="multisig",
              member3_address="member3_mint",
              member3_value=None):
        return {
            "group_pointer_authority":
                group_pointer_authority,
            "group_address": group_address,
            "group": group_value,
            "member_pointer_authority":
                member_pointer_authority,
            "member_address": member_address,
            "member": member_value,
            "member2_pointer_authority":
                member2_pointer_authority,
            "member2_address": member2_address,
            "member2": member2_value,
            "member3_pointer_authority":
                member3_pointer_authority,
            "member3_address": member3_address,
            "member3": member3_value}

    before = state()
    live = state(group_value=group(
        "holder", 0, GM_MAX_SIZE_BEFORE))
    one_member = state(group_value=group(
        "holder", 1, GM_MAX_SIZE_BEFORE),
        member_value={"member_number": 1})
    raised = state(group_value=group(
        "holder", 1, GM_MAX_SIZE_AFTER),
        member_value={"member_number": 1})
    two_members = state(group_value=group(
        "holder", 2, GM_MAX_SIZE_AFTER),
        member_value={"member_number": 1},
        member2_value={"member_number": 2})
    group_rotated = {**two_members, "group": group(
        "new_group_authority", 2, GM_MAX_SIZE_AFTER)}
    group_raised = {**two_members, "group": group(
        "new_group_authority", 2, GM_MAX_SIZE_FINAL)}
    group_back = {**two_members, "group": group(
        "holder", 2, GM_MAX_SIZE_FINAL)}
    group_multisig = {**two_members, "group": group(
        "multisig", 2, GM_MAX_SIZE_FINAL)}
    pointed_out = {**group_multisig,
                   "group_address": "external"}
    pointer_rotated = {
        **group_multisig,
        "group_pointer_authority":
            "new_pointer_authority"}
    new_pointed_out = {**pointer_rotated,
                       "group_address": "external"}
    pointer_cleared = {
        **pointer_rotated, "group_pointer_authority": None}
    member_pointed_out = {
        **pointer_cleared, "member_address": "external"}
    member_pointer_rotated = {
        **pointer_cleared,
        "member_pointer_authority":
            "new_pointer_authority"}
    member_pointer_cleared = {
        **member_pointer_rotated,
        "member_pointer_authority": None}

    def signers(*pubkeys):
        return [(pubkey, True) for pubkey in pubkeys]

    def init_member(mint, authority, signer_accounts=(),
                    authority_signer=False):
        return initialize_token_group_member_instruction(
            mint, mint, payer, True, group_mint, authority,
            signer_accounts,
            group_authority_signer=authority_signer)

    def update_max(authority, signer_accounts, max_size,
                   authority_signer=False):
        return update_token_group_max_size_instruction(
            group_mint, authority, signer_accounts,
            max_size, authority_signer)

    def rotate_group(authority, signer_accounts,
                     new_authority, authority_signer=False):
        return update_token_group_authority_instruction(
            group_mint, authority, signer_accounts,
            new_authority, authority_signer)

    def group_pointer(authority, signer_accounts, address,
                      authority_signer=False):
        return update_group_pointer_instruction(
            group_mint, authority, signer_accounts,
            address, authority_signer)

    def member_pointer(authority, signer_accounts, address,
                       authority_signer=False):
        return update_group_member_pointer_instruction(
            member_mint, authority, signer_accounts,
            address, authority_signer)

    def pointer_rotate(mint, authority, signer_accounts,
                       authority_type, new_authority,
                       authority_signer=False):
        return multisig_set_authority_instruction(
            mint, authority, signer_accounts,
            authority_type, new_authority,
            behavior.TOKEN_2022_PROGRAM_ID,
            authority_signer=authority_signer)

    threshold = "one member is below the 2-of-3 threshold"
    duplicate = ("one member listed twice is still one "
                 "distinct member")
    nonmember = ("a nonmember signature does not count "
                 "toward the threshold")
    stuck = ("the pinned processor requires the group "
             "update authority account itself to sign, "
             "so two members beside the unsigned "
             "multisig cannot fill the role")
    return [
        ("reinitialize-group-pointer",
         initialize_group_pointer_instruction(
             group_mint, mallory, external),
         False, "the group pointer cannot be "
                "initialized after the mint", (), before),
        ("reinitialize-group-member-pointer",
         initialize_group_member_pointer_instruction(
             member_mint, mallory, external),
         False, "the group member pointer cannot be "
                "initialized after the mint", (), before),
        ("initialize-group-unsigned-mint-authority",
         initialize_token_group_instruction(
             group_mint, group_mint, mallory, False,
             holder, GM_MAX_SIZE_BEFORE),
         False, "the mint authority account does not "
                "sign", (), before),
        ("initialize-group-wrong-mint-authority",
         initialize_token_group_instruction(
             group_mint, group_mint, mallory, True,
             holder, GM_MAX_SIZE_BEFORE),
         False, "the signer is not the mint authority",
         ("mallory",), before),
        ("initialize-group",
         initialize_token_group_instruction(
             group_mint, group_mint, payer, True,
             holder, GM_MAX_SIZE_BEFORE),
         True, None, (), live),
        ("reinitialize-group",
         initialize_token_group_instruction(
             group_mint, group_mint, payer, True,
             mallory, GM_MAX_SIZE_AFTER),
         False, "the token group is already "
                "initialized", (), live),
        ("initialize-member-unsigned-group-authority",
         init_member(member_mint, holder),
         False, "the group update authority account "
                "does not sign", (), live),
        ("initialize-member-wrong-group-authority",
         init_member(member_mint, mallory,
                     authority_signer=True),
         False, "the signer is not the group update "
                "authority", ("mallory",), live),
        ("initialize-member",
         init_member(member_mint, holder,
                     authority_signer=True),
         True, None, ("holder",), one_member),
        ("reinitialize-member",
         init_member(member_mint, holder,
                     authority_signer=True),
         False, "the token group member is already "
                "initialized", ("holder",), one_member),
        ("initialize-member2-at-cap",
         init_member(member2_mint, holder,
                     authority_signer=True),
         False, "the group is at its max_size",
         ("holder",), one_member),
        ("update-max-size-unsigned-authority",
         update_max(holder, (), GM_MAX_SIZE_AFTER),
         False, "the group update authority account "
                "does not sign", (), one_member),
        ("update-max-size-wrong-authority",
         update_max(mallory, (), GM_MAX_SIZE_AFTER,
                    authority_signer=True),
         False, "the signer is not the group update "
                "authority", ("mallory",), one_member),
        ("update-max-size-below-size",
         update_max(holder, (), 0, authority_signer=True),
         False, "the new max_size is below the current "
                "size", ("holder",), one_member),
        ("update-max-size",
         update_max(holder, (), GM_MAX_SIZE_AFTER,
                    authority_signer=True),
         True, None, ("holder",), raised),
        ("initialize-member2",
         init_member(member2_mint, holder,
                     authority_signer=True),
         True, None, ("holder",), two_members),
        ("rotate-group-authority-unsigned",
         rotate_group(holder, (), new_group),
         False, "the group update authority account "
                "does not sign", (), two_members),
        ("rotate-group-authority-wrong-authority",
         rotate_group(mallory, (), new_group,
                      authority_signer=True),
         False, "the signer is not the group update "
                "authority", ("mallory",), two_members),
        ("rotate-group-authority",
         rotate_group(holder, (), new_group,
                      authority_signer=True),
         True, None, ("holder",), group_rotated),
        ("update-max-size-by-former-authority",
         update_max(holder, (), GM_MAX_SIZE_FINAL,
                    authority_signer=True),
         False, "the former authority is no longer the "
                "group update authority", ("holder",),
         group_rotated),
        ("update-max-size-by-new-authority",
         update_max(new_group, (), GM_MAX_SIZE_FINAL,
                    authority_signer=True),
         True, None, ("new_group_authority",),
         group_raised),
        ("rotate-group-authority-back-by-new-authority",
         rotate_group(new_group, (), holder,
                      authority_signer=True),
         True, None, ("new_group_authority",), group_back),
        ("rotate-group-authority-to-multisig",
         rotate_group(holder, (), multisig,
                      authority_signer=True),
         True, None, ("holder",), group_multisig),
        ("update-max-size-by-multisig-one-member",
         update_max(multisig, signers(a),
                    GM_MAX_SIZE_FINAL + 1),
         False, threshold, ("member_a",), group_multisig),
        ("update-max-size-by-multisig-duplicate-member",
         update_max(multisig, signers(a, a),
                    GM_MAX_SIZE_FINAL + 1),
         False, duplicate, ("member_a",), group_multisig),
        ("update-max-size-by-multisig-"
         "member-and-nonmember",
         update_max(multisig, signers(a, mallory),
                    GM_MAX_SIZE_FINAL + 1),
         False, nonmember, ("member_a", "mallory"),
         group_multisig),
        ("update-max-size-by-multisig-two-members",
         update_max(multisig, signers(a, b),
                    GM_MAX_SIZE_FINAL + 1),
         False, stuck, ("member_a", "member_b"),
         group_multisig),
        ("rotate-group-authority-by-multisig-two-members",
         rotate_group(multisig, signers(a, b), holder),
         False, stuck, ("member_a", "member_b"),
         group_multisig),
        ("initialize-member3-by-multisig-one-member",
         init_member(member3_mint, multisig, signers(a)),
         False, threshold, ("member_a",), group_multisig),
        ("initialize-member3-by-multisig-"
         "duplicate-member",
         init_member(member3_mint, multisig,
                     signers(a, a)),
         False, duplicate, ("member_a",), group_multisig),
        ("initialize-member3-by-multisig-"
         "member-and-nonmember",
         init_member(member3_mint, multisig,
                     signers(a, mallory)),
         False, nonmember, ("member_a", "mallory"),
         group_multisig),
        ("initialize-member3-by-multisig-two-members",
         init_member(member3_mint, multisig,
                     signers(a, b)),
         False, stuck, ("member_a", "member_b"),
         group_multisig),
        ("update-group-pointer-one-member",
         group_pointer(multisig, signers(a), external),
         False, threshold, ("member_a",), group_multisig),
        ("update-group-pointer-duplicate-member",
         group_pointer(multisig, signers(a, a), external),
         False, duplicate, ("member_a",), group_multisig),
        ("update-group-pointer-member-and-nonmember",
         group_pointer(multisig, signers(a, mallory),
                       external),
         False, nonmember, ("member_a", "mallory"),
         group_multisig),
        ("update-group-pointer-wrong-authority",
         group_pointer(mallory, (), external,
                       authority_signer=True),
         False, "the signer is not the group pointer "
                "authority", ("mallory",), group_multisig),
        ("update-group-pointer-two-members",
         group_pointer(multisig, signers(a, b), external),
         True, None, ("member_a", "member_b"),
         pointed_out),
        ("update-group-pointer-back-two-members",
         group_pointer(multisig, signers(b, c),
                       group_mint),
         True, None, ("member_b", "member_c"),
         group_multisig),
        ("rotate-group-pointer-authority-one-member",
         pointer_rotate(group_mint, multisig, signers(c),
                        13, new_pointer),
         False, threshold, ("member_c",), group_multisig),
        ("rotate-group-pointer-authority-duplicate-member",
         pointer_rotate(group_mint, multisig,
                        signers(c, c), 13, new_pointer),
         False, duplicate, ("member_c",), group_multisig),
        ("rotate-group-pointer-authority-"
         "member-and-nonmember",
         pointer_rotate(group_mint, multisig,
                        signers(c, mallory), 13,
                        new_pointer),
         False, nonmember, ("member_c", "mallory"),
         group_multisig),
        ("rotate-group-pointer-authority-wrong-authority",
         pointer_rotate(group_mint, mallory, (), 13,
                        new_pointer, authority_signer=True),
         False, "the signer is not the group pointer "
                "authority", ("mallory",), group_multisig),
        ("rotate-group-pointer-authority-two-members",
         pointer_rotate(group_mint, multisig,
                        signers(b, c), 13, new_pointer),
         True, None, ("member_b", "member_c"),
         pointer_rotated),
        ("update-group-pointer-by-former-multisig",
         group_pointer(multisig, signers(a, b), external),
         False, "the multisig is no longer the group "
                "pointer authority",
         ("member_a", "member_b"), pointer_rotated),
        ("update-group-pointer-by-new-authority",
         group_pointer(new_pointer, (), external,
                       authority_signer=True),
         True, None, ("new_pointer_authority",),
         new_pointed_out),
        ("update-group-pointer-back-by-new-authority",
         group_pointer(new_pointer, (), group_mint,
                       authority_signer=True),
         True, None, ("new_pointer_authority",),
         pointer_rotated),
        ("clear-group-pointer-authority",
         pointer_rotate(group_mint, new_pointer, (), 13,
                        None, authority_signer=True),
         True, None, ("new_pointer_authority",),
         pointer_cleared),
        ("update-group-pointer-after-clear",
         group_pointer(new_pointer, (), external,
                       authority_signer=True),
         False, "the group pointer authority is cleared",
         ("new_pointer_authority",), pointer_cleared),
        ("update-member-pointer-one-member",
         member_pointer(multisig, signers(a), external),
         False, threshold, ("member_a",),
         pointer_cleared),
        ("update-member-pointer-two-members",
         member_pointer(multisig, signers(a, b), external),
         True, None, ("member_a", "member_b"),
         member_pointed_out),
        ("update-member-pointer-back-two-members",
         member_pointer(multisig, signers(a, c),
                        member_mint),
         True, None, ("member_a", "member_c"),
         pointer_cleared),
        ("rotate-member-pointer-authority-two-members",
         pointer_rotate(member_mint, multisig,
                        signers(b, c), 14, new_pointer),
         True, None, ("member_b", "member_c"),
         member_pointer_rotated),
        ("update-member-pointer-by-former-multisig",
         member_pointer(multisig, signers(a, b), external),
         False, "the multisig is no longer the member "
                "pointer authority",
         ("member_a", "member_b"),
         member_pointer_rotated),
        ("clear-member-pointer-authority",
         pointer_rotate(member_mint, new_pointer, (), 14,
                        None, authority_signer=True),
         True, None, ("new_pointer_authority",),
         member_pointer_cleared),
        ("update-member-pointer-after-clear",
         member_pointer(new_pointer, (), external,
                        authority_signer=True),
         False, "the member pointer authority is cleared",
         ("new_pointer_authority",),
         member_pointer_cleared),
        ("update-max-size-by-former-holder",
         update_max(holder, (), GM_MAX_SIZE_FINAL + 1,
                    authority_signer=True),
         False, "the holder is no longer the group "
                "update authority", ("holder",),
         member_pointer_cleared),
    ]


def _multisig_group_member_leg(url, payer):
    """Token-2022 GroupPointer, TokenGroup,
    GroupMemberPointer, and TokenGroupMember under a
    2-of-3 multisig.

    Setup creates and initializes the multisig, creates
    the four 234-byte mints funded with the
    rent-exempt lamports for their final sizes,
    initializes each pointer naming the multisig as
    authority and its own mint as the pointed-at
    address before InitializeMint2 (the validator payer
    is mint authority, no freeze authority). The
    multisig_group_member_cases sequence then runs as
    signed transactions with the validator payer as fee
    payer; bytes and lamports of the multisig, the
    group mint, all three member mints, and the
    external
    pointer target (never created) are read back after
    every case and compared to the exact modeled state,
    refusals included, so the mints' growth when the
    group and member TLVs land and their unmoving
    lamports are checked case by case. Genesis preload
    of the pinned Token-2022 bytes, as in the other
    legs; not an audit."""
    token_key = chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID)
    system_key = chain.b58decode(SYSTEM_PROGRAM)

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-group-member-"
            f"{name}".encode()).digest())

    member_kps = {role: throwaway(role.replace("_", "-"))
                  for role in ("member_a", "member_b",
                               "member_c")}
    holder = throwaway("holder")
    mallory = throwaway("mallory")
    new_pointer = throwaway("new-pointer-authority")
    new_group = throwaway("new-group-authority")
    external = throwaway("external")
    account_kps = {
        role: throwaway(role.replace("_", "-"))
        for role in ("multisig", "group_mint",
                     "member_mint", "member2_mint",
                     "member3_mint")}
    multisig = account_kps["multisig"].pubkey
    group_mint = account_kps["group_mint"].pubkey
    member_mint = account_kps["member_mint"].pubkey
    member2_mint = account_kps["member2_mint"].pubkey
    member3_mint = account_kps["member3_mint"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    addresses = {
        "multisig": multisig, "group_mint": group_mint,
        "member_mint": member_mint,
        "member2_mint": member2_mint,
        "member3_mint": member3_mint,
        "external": external.pubkey,
        "holder": holder.pubkey,
        "mallory": mallory.pubkey, "payer": payer.pubkey,
        "new_pointer_authority": new_pointer.pubkey,
        "new_group_authority": new_group.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    role_pubkeys = {**addresses, None: None}

    def modeled_group_mint(model):
        group = model["group"]
        return group_mint_bytes(
            payer.pubkey, group_mint,
            role_pubkeys[model["group_pointer_authority"]],
            role_pubkeys[model["group_address"]],
            None if group is None else {
                **group,
                "update_authority": role_pubkeys[
                    group["update_authority"]]})

    def modeled_member_mint(model, prefix, mint):
        return member_mint_bytes(
            payer.pubkey, mint, group_mint,
            role_pubkeys[
                model[f"{prefix}_pointer_authority"]],
            role_pubkeys[model[f"{prefix}_address"]],
            model[prefix])

    cases = multisig_group_member_cases(addresses)
    pre_model = cases[0][5]
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    multisig_rent = _rpc(
        url, "getMinimumBalanceForRentExemption",
        [MULTISIG_LEN])
    group_lamports = _rpc(
        url, "getMinimumBalanceForRentExemption",
        [GM_GROUP_MINT_LEN_AFTER])
    member_lamports = _rpc(
        url, "getMinimumBalanceForRentExemption",
        [GM_MEMBER_MINT_LEN_AFTER])
    for role, space, lamports in (
            ("multisig", MULTISIG_LEN, multisig_rent),
            ("group_mint", GM_MINT_LEN_BEFORE_GROUP,
             group_lamports),
            ("member_mint", GM_MINT_LEN_BEFORE_GROUP,
             member_lamports),
            ("member2_mint", GM_MINT_LEN_BEFORE_GROUP,
             member_lamports),
            ("member3_mint", GM_MINT_LEN_BEFORE_GROUP,
             member_lamports)):
        kp = account_kps[role]
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, lamports, space)
            + token_key)])
    send_step("initialize-multisig", [payer], [
        initialize_multisig_instruction(
            multisig, members, MULTISIG_M,
            behavior.TOKEN_2022_PROGRAM_ID)])
    send_step("initialize-group-pointer", [payer], [
        initialize_group_pointer_instruction(
            group_mint, multisig, group_mint)])
    send_step("initialize-group-mint", [payer], [
        initialize_mint2_instruction(
            group_mint, behavior.DECIMALS, payer.pubkey,
            None, behavior.TOKEN_2022_PROGRAM_ID)])
    for role, mint in (("member", member_mint),
                       ("member2", member2_mint),
                       ("member3", member3_mint)):
        send_step(f"initialize-{role}-pointer", [payer], [
            initialize_group_member_pointer_instruction(
                mint, multisig, mint)])
        send_step(f"initialize-{role}-mint", [payer], [
            initialize_mint2_instruction(
                mint, behavior.DECIMALS, payer.pubkey,
                None, behavior.TOKEN_2022_PROGRAM_ID)])

    def modeled_state(model):
        return {
            "multisig": multisig_bytes(MULTISIG_M, members),
            "group_mint": modeled_group_mint(model),
            "member_mint": modeled_member_mint(
                model, "member", member_mint),
            "member2_mint": modeled_member_mint(
                model, "member2", member2_mint),
            "member3_mint": modeled_member_mint(
                model, "member3", member3_mint),
            "external": None,
        }

    def modeled_lamports(model):
        return {"multisig": multisig_rent,
                "group_mint": group_lamports,
                "member_mint": member_lamports,
                "member2_mint": member_lamports,
                "member3_mint": member_lamports,
                "external": 0}

    watched = {"multisig": multisig,
               "group_mint": group_mint,
               "member_mint": member_mint,
               "member2_mint": member2_mint,
               "member3_mint": member3_mint,
               "external": external.pubkey}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    signer_kps = {**member_kps, "holder": holder,
                  "mallory": mallory,
                  "new_pointer_authority": new_pointer,
                  "new_group_authority": new_group}
    previous = snapshot()
    pre_state_match = all(
        previous[role]
        == (modeled_lamports(pre_model)[role],
            modeled_state(pre_model)[role])
        for role in watched)
    rows = []
    final_model = pre_model
    for label, instruction, expect_ok, reason, signers, \
            model in cases:
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            [instruction])
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        expected_lamports = modeled_lamports(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == expected_lamports[role]
                for role in watched),
            "group_mint_len": len(expected["group_mint"]),
            "member_mint_len":
                len(expected["member_mint"]),
            "member2_mint_len":
                len(expected["member2_mint"]),
            "member3_mint_len":
                len(expected["member3_mint"]),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
        final_model = model
    final = previous
    group_decoded = group_mint_decode(
        final["group_mint"][1]) or {}
    group = group_decoded.get("group") or {}
    member_decoded = member_mint_decode(
        final["member_mint"][1]) or {}
    member = member_decoded.get("member") or {}
    member2_decoded = member_mint_decode(
        final["member2_mint"][1]) or {}
    member2 = member2_decoded.get("member") or {}
    member3_decoded = member_mint_decode(
        final["member3_mint"][1]) or {}
    member3 = member3_decoded.get("member") or {}

    def b58_or_none(pubkey):
        return (None if pubkey is None
                else chain.b58encode(pubkey))

    leg = {
        "note": "pinned Token-2022 bytes preloaded at its "
                "canonical id, as in the token legs; one "
                "mint carries GroupPointer and TokenGroup "
                "and two member mints carry "
                "GroupMemberPointer and "
                "TokenGroupMember (a third member mint "
                "carries only the pointer), with one "
                "2-of-3 multisig as every pointer "
                "authority. Under a single-key group "
                "update authority, a member at the cap "
                "and a max_size below the current size "
                "are refused, raising the cap admits "
                "the second member, and the authority "
                "rotates between single keys. Once it "
                "is rotated to the multisig, two "
                "members signing beside the unsigned "
                "multisig account are refused on "
                "initializing a member, updating "
                "max_size, and rotating the authority: "
                "the pinned processor requires that "
                "authority account itself to sign, so "
                "a multisig cannot fill the role and "
                "the group is then stuck with it. "
                "Updating each "
                "pointer and rotating its authority "
                "(SetAuthority types 13 and 14) move "
                "only at two distinct members; the "
                "former multisig is then refused, the "
                "new key updates the pointer and clears "
                "its authority, and updating after the "
                "clear is refused. The "
                "token-group interface has no "
                "remove-member instruction, so members "
                "cannot be removed and the size only "
                "grows. A pointer to an account another "
                "program owns, a multisig mint authority "
                "initializing the group or a member, "
                "and other extensions are not "
                "exercised; not an audit",
        "token_program_id": behavior.TOKEN_2022_PROGRAM_ID,
        "multisig_len": MULTISIG_LEN,
        "members": [chain.b58encode(m) for m in members],
        "multisig_account": chain.b58encode(multisig),
        "group_mint": chain.b58encode(group_mint),
        "member_mint": chain.b58encode(member_mint),
        "member2_mint": chain.b58encode(member2_mint),
        "member3_mint": chain.b58encode(member3_mint),
        "mint_len_before_group": GM_MINT_LEN_BEFORE_GROUP,
        "group_mint_len_after":
            len(final["group_mint"][1] or b""),
        "member_mint_len_after":
            len(final["member_mint"][1] or b""),
        "member2_mint_len_after":
            len(final["member2_mint"][1] or b""),
        "member3_mint_len_after":
            len(final["member3_mint"][1] or b""),
        "group_mint_lamports": group_lamports,
        "member_mint_lamports": member_lamports,
        "external_address": external.address,
        "group_pointer_authority_after": b58_or_none(
            group_decoded.get("pointer_authority")),
        "group_address_after": b58_or_none(
            group_decoded.get("group_address")),
        "group_update_authority_after": b58_or_none(
            group.get("update_authority")),
        "group_size_after": group.get("size"),
        "group_max_size_after": group.get("max_size"),
        "member_pointer_authority_after": b58_or_none(
            member_decoded.get("pointer_authority")),
        "member_address_after": b58_or_none(
            member_decoded.get("member_address")),
        "member_number_after": member.get("member_number"),
        "member2_pointer_authority_after": b58_or_none(
            member2_decoded.get("pointer_authority")),
        "member2_address_after": b58_or_none(
            member2_decoded.get("member_address")),
        "member2_number_after":
            member2.get("member_number"),
        "member3_pointer_authority_after": b58_or_none(
            member3_decoded.get("pointer_authority")),
        "member3_address_after": b58_or_none(
            member3_decoded.get("member_address")),
        "member3_number_after":
            member3.get("member_number"),
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "bytes_match": {
            role: final[role][1]
            == modeled_state(final_model)[role]
            for role in watched},
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "group_mint_decoded":
            behavior.decode_mint(final["group_mint"][1]),
        "group_decoded": {
            "pointer_authority": b58_or_none(
                group_decoded.get("pointer_authority")),
            "group_address": b58_or_none(
                group_decoded.get("group_address")),
            "update_authority": b58_or_none(
                group.get("update_authority")),
            "mint": b58_or_none(group.get("mint")),
            "size": group.get("size"),
            "max_size": group.get("max_size")},
        "member_decoded": {
            "pointer_authority": b58_or_none(
                member_decoded.get("pointer_authority")),
            "member_address": b58_or_none(
                member_decoded.get("member_address")),
            "mint": b58_or_none(member.get("mint")),
            "group": b58_or_none(member.get("group")),
            "member_number": member.get("member_number")},
        "member2_decoded": {
            "pointer_authority": b58_or_none(
                member2_decoded.get("pointer_authority")),
            "member_address": b58_or_none(
                member2_decoded.get("member_address")),
            "mint": b58_or_none(member2.get("mint")),
            "group": b58_or_none(member2.get("group")),
            "member_number":
                member2.get("member_number")},
        "member3_decoded": {
            "pointer_authority": b58_or_none(
                member3_decoded.get("pointer_authority")),
            "member_address": b58_or_none(
                member3_decoded.get("member_address")),
            "mint": b58_or_none(member3.get("mint")),
            "group": b58_or_none(member3.get("group")),
            "member_number":
                member3.get("member_number")},
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["actual_ok"])
        and all(leg["bytes_match"].values()))
    return leg


# --- pinned Token-2022 memo-transfer / CPI-guard leg -------------
# The extension legs above left the two account extensions
# MemoTransfer and CpiGuard unexercised; this leg puts both
# on one 176-byte destination account owned by a 2-of-3
# multisig, and CpiGuard on the 176-byte source. Layouts and
# instruction shapes are the SPL Token-2022 interface's:
# MemoTransfer is extension type 8 and CpiGuard type 11,
# each a one-byte bool TLV after the 165-byte base account
# and the account-type byte (2), so an account carrying
# both is 165 + 1 + 5 + 5 = 176 bytes and the TLVs appear
# in enable order with zero padding after them. The
# instructions are data [30, 0] / [30, 1] to enable and
# disable required incoming memos and [34, 0] / [34, 1]
# for the CPI guard lock; accounts are the token account
# writable, its owner authority, then the multisig signer
# accounts when the owner is a multisig. Neither enable
# reallocates: the account must already carry the space,
# so a 165-byte account and a 170-byte ATA (ImmutableOwner
# tail only) refuse both enables unchanged, which is why
# the RecoverNested CPI at the end of the leg cannot be
# memo-gated or guard-locked at its destination ATA in
# this shape. With required memos on, a transfer into the
# destination -- checked, plain, or by a delegate -- is
# refused unless the immediately preceding instruction
# in the same transaction is the pinned Memo program's;
# an empty memo and a zero-account memo both count, a
# memo after the transfer or separated from it by another
# instruction does not, MintTo into the account is not
# gated, and transferring out of it needs no memo. The
# CPI guard lock, sampled direct because no pinned
# program CPIs a transfer out of a guard-enabled account
# (RecoverNested's source and destination are ATAs with
# no room for the extension): direct transfer in and
# out, approve, delegate transfer, and burn all still
# work with the lock on, but rotating the account owner
# (SetAuthority type 2) is refused while locked and
# succeeds after disabling. Enable and disable are
# idempotent, a trailing instruction byte is accepted,
# and an unknown sub-discriminant is refused. Outgoing
# CPI blocking itself, freeze/thaw and close under the
# lock, and other extensions are not exercised.
MC_ACCOUNT_LEN = 176
MC_PLAIN_LEN = 165
MC_ATA_LEN = 170
MC_SRC_AMOUNT = 1_000_000
MC_DST_AMOUNT_BEFORE = 7
MC_REFUSAL_AMOUNT = 111_111
MC_EMPTY_MEMO_AMOUNT = 123_457
MC_PLAIN_MEMO_AMOUNT = 23_456
MC_MINT_TO_AMOUNT = 500
MC_TRANSFER_OUT_AMOUNT = 3
MC_APPROVED_AMOUNT = 50_000
MC_DELEGATE_AMOUNT = 10_001
MC_AFTER_DISABLE_AMOUNT = 10_000
MC_INTO_GUARD_AMOUNT = 20_000
MC_FROM_GUARD_AMOUNT = 30_000
MC_REAPPROVED_AMOUNT = 60_000
MC_GUARD_DELEGATE_AMOUNT = 15_001
MC_BURN_AMOUNT = 111
MC_OWNER_ATA_AMOUNT = 111
MC_NESTED_AMOUNT = 424_242
MC_DEST_ATA_AMOUNT_BEFORE = 7


def memo_transfer_instruction(account, authority,
                              signer_accounts, enable,
                              authority_signer=False,
                              data=None):
    """Enable/disable required incoming memos tuple.
    Pure. Data [30, 0] enables and [30, 1] disables;
    accounts are the token account writable, the owner
    authority, then the multisig signer accounts.
    authority_signer is the single-key form; data
    overrides the instruction bytes for the shape
    refusals."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(account, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            data if data is not None
            else bytes([30, 0 if enable else 1]))


def cpi_guard_instruction(account, authority,
                          signer_accounts, enable,
                          authority_signer=False,
                          data=None):
    """Enable/disable the CPI guard lock tuple. Pure.
    Data [34, 0] locks and [34, 1] unlocks; account
    order and the data override are as in
    memo_transfer_instruction."""
    return (chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID),
            [(account, False, True),
             (authority, authority_signer, False)]
            + [(pubkey, signer, False)
               for pubkey, signer in signer_accounts],
            data if data is not None
            else bytes([34, 0 if enable else 1]))


def memo_instruction(data, signer_accounts=()):
    """Pinned Memo program instruction tuple. Pure.
    signer_accounts is [(pubkey, signer)]; the empty
    list is the zero-account memo form."""
    return (chain.b58decode(memo_bridge.MEMO_PROGRAM_ID),
            [(pubkey, signer, False)
             for pubkey, signer in signer_accounts],
            data)


def memo_cpi_account_bytes(mint, owner, amount, delegate,
                           delegated_amount, extensions):
    """Exact modeled bytes of a 176-byte account. Pure.
    The 165-byte base account, account type 2, then the
    extension TLVs in enable order -- extensions is a
    list of (type, bool) -- zero-padded to 176 bytes,
    the shape the account is created at before any
    extension is enabled."""
    out = (behavior.encode_account({
               "initialized": True, "mint": mint,
               "owner": owner, "amount": amount,
               "delegate": delegate, "state": 1,
               "is_native": None,
               "delegated_amount": delegated_amount,
               "close_authority": None})
           + bytes([2])
           + b"".join(struct.pack("<HH", kind, 1)
                      + bytes([1 if value else 0])
                      for kind, value in extensions))
    return out + bytes(MC_ACCOUNT_LEN - len(out))


def memo_cpi_decode(data):
    """Decoded MemoTransfer/CpiGuard flags of a modeled
    account tail, or None if the tail is not account
    type 2 followed by one-byte bool TLVs and zero
    padding. Pure. Keys are the extension types 8 and
    11; an extension never enabled is absent."""
    if not data or len(data) != MC_ACCOUNT_LEN:
        return None
    if data[behavior.ACCOUNT_LEN] != 2:
        return None
    decoded = {}
    pos = behavior.ACCOUNT_LEN + 1
    while pos < len(data):
        if data[pos:] == bytes(len(data) - pos):
            return decoded
        if pos + 5 > len(data):
            return None
        kind, size = struct.unpack_from("<HH", data, pos)
        if size != 1 or kind not in (8, 11) \
                or kind in decoded \
                or data[pos + 4] not in (0, 1):
            return None
        decoded[kind] = bool(data[pos + 4])
        pos += 5
    return decoded


def multisig_memo_cpi_guard_cases(addresses):
    """(label, instructions, expect_ok, reason, signers,
    model) rows. Pure. instructions is a tuple of
    instruction tuples sent as one signed transaction,
    because the memo cases are about what precedes the
    transfer inside the transaction. addresses carries
    member_a..c, mallory, holder, delegate, new_holder,
    wallet, payer, multisig, mint, src, dst, plain,
    owner_mint, owner_ata, nested, and dest_ata. The
    multisig is already initialized 2-of-3 and owns
    dst; holder owns src and the 165-byte plain
    account; the payer is mint authority; the nested
    ATA is funded and its destination ATA pre-created,
    as in the RecoverNested legs. Model is the exact
    state after the case: src/dst amounts, mint supply,
    the three extension flags (None before the first
    enable writes the TLV), the source owner role, the
    delegated amount left, and the nested/destination
    ATA amounts, nested closure, and wallet rent.
    Each refusal differs from a succeeding instruction
    in one respect -- threshold, repetition, signer
    set, authority account, sub-discriminant, memo
    placement, the guard lock, or account space."""
    a, b, c = (addresses[role] for role in
               ("member_a", "member_b", "member_c"))
    multisig, mint = addresses["multisig"], addresses["mint"]
    src, dst = addresses["src"], addresses["dst"]
    plain = addresses["plain"]
    holder, mallory = addresses["holder"], addresses["mallory"]
    delegate = addresses["delegate"]
    new_holder = addresses["new_holder"]
    wallet, payer = addresses["wallet"], addresses["payer"]
    nested, dest_ata = addresses["nested"], addresses["dest_ata"]
    owner_ata = addresses["owner_ata"]
    owner_mint = addresses["owner_mint"]

    before = {
        "src_amount": MC_SRC_AMOUNT,
        "dst_amount": MC_DST_AMOUNT_BEFORE,
        "supply": (MC_SRC_AMOUNT + MC_DST_AMOUNT_BEFORE
                   + MC_NESTED_AMOUNT
                   + MC_DEST_ATA_AMOUNT_BEFORE),
        "memo_dst": None, "cpi_dst": None, "cpi_src": None,
        "src_owner": "holder", "delegated_amount": 0,
        "nested_amount": MC_NESTED_AMOUNT,
        "dest_ata_amount": MC_DEST_ATA_AMOUNT_BEFORE,
        "nested_closed": False, "wallet_rent": False}

    def moved(state, amount):
        return {**state,
                "src_amount": state["src_amount"] - amount,
                "dst_amount": state["dst_amount"] + amount}

    memo_on = {**before, "memo_dst": True}
    after_empty = moved(memo_on, MC_EMPTY_MEMO_AMOUNT)
    after_plain = moved(after_empty, MC_PLAIN_MEMO_AMOUNT)
    after_mint = {**after_plain,
                  "dst_amount": after_plain["dst_amount"]
                  + MC_MINT_TO_AMOUNT,
                  "supply": after_plain["supply"]
                  + MC_MINT_TO_AMOUNT}
    after_out = {**after_mint,
                 "src_amount": after_mint["src_amount"]
                 + MC_TRANSFER_OUT_AMOUNT,
                 "dst_amount": after_mint["dst_amount"]
                 - MC_TRANSFER_OUT_AMOUNT}
    approved = {**after_out,
                "delegated_amount": MC_APPROVED_AMOUNT}
    after_delegate = {
        **moved(approved, MC_DELEGATE_AMOUNT),
        "delegated_amount": MC_APPROVED_AMOUNT
        - MC_DELEGATE_AMOUNT}
    memo_off = {**after_delegate, "memo_dst": False}
    after_disable = moved(memo_off, MC_AFTER_DISABLE_AMOUNT)
    guard_dst = {**after_disable, "cpi_dst": True}
    after_into_guard = moved(guard_dst, MC_INTO_GUARD_AMOUNT)
    guard_dst_off = {**after_into_guard, "cpi_dst": False}
    guard_src = {**guard_dst_off, "cpi_src": True}
    after_from_guard = moved(guard_src, MC_FROM_GUARD_AMOUNT)
    reapproved = {**after_from_guard,
                  "delegated_amount": MC_REAPPROVED_AMOUNT}
    after_guard_delegate = {
        **moved(reapproved, MC_GUARD_DELEGATE_AMOUNT),
        "delegated_amount": MC_REAPPROVED_AMOUNT
        - MC_GUARD_DELEGATE_AMOUNT}
    after_burn = {
        **after_guard_delegate,
        "src_amount": after_guard_delegate["src_amount"]
        - MC_BURN_AMOUNT,
        "supply": after_guard_delegate["supply"]
        - MC_BURN_AMOUNT}
    guard_src_off = {**after_burn, "cpi_src": False}
    # Owner rotation also clears the delegate, its
    # remaining delegated amount, and the delegate
    # COption slot bytes.
    rotated = {**guard_src_off, "src_owner": "new_holder",
               "delegated_amount": 0}
    guard_src_new = {**rotated, "cpi_src": True}
    recovered = {
        **guard_src_new, "nested_amount": 0,
        "dest_ata_amount": MC_DEST_ATA_AMOUNT_BEFORE
        + MC_NESTED_AMOUNT,
        "nested_closed": True, "wallet_rent": True}

    def memo_dst(enable, signer_accounts, data=None):
        return memo_transfer_instruction(
            dst, multisig, signer_accounts, enable,
            data=data)

    def guard_dst_ix(enable, signer_accounts, data=None):
        return cpi_guard_instruction(
            dst, multisig, signer_accounts, enable,
            data=data)

    def checked(source, dest, authority, signer_accounts,
                amount, authority_signer=False):
        return extension_transfer_checked_instruction(
            source, mint, dest, authority, signer_accounts,
            amount, authority_signer)

    def into_dst(amount):
        return checked(src, dst, holder, [], amount,
                       authority_signer=True)

    threshold = "one member is below the 2-of-3 threshold"
    duplicate = ("one member listed twice is still one "
                 "distinct member")
    nonmember = ("a nonmember signature does not count "
                 "toward the threshold")
    no_memo = ("the destination requires an immediately "
               "preceding memo instruction")
    no_space = ("the account carries no space for the "
                "extension TLV and the enable does not "
                "reallocate")
    return [
        ("enable-memo-one-member",
         (memo_dst(True, [(a, True)]),),
         False, threshold, ("member_a",), before),
        ("enable-memo-duplicate-member",
         (memo_dst(True, [(a, True), (a, True)]),),
         False, duplicate, ("member_a",), before),
        ("enable-memo-member-and-nonmember",
         (memo_dst(True, [(a, True), (mallory, True)]),),
         False, nonmember, ("member_a", "mallory"), before),
        ("enable-memo-wrong-authority",
         (memo_transfer_instruction(
             dst, mallory, [], True,
             authority_signer=True),),
         False, "the signer is not the account owner",
         ("mallory",), before),
        ("enable-memo-invalid-subdiscriminant",
         (memo_dst(True, [(a, True), (b, True)],
                   data=bytes([30, 2])),),
         False, "sub-discriminant 2 is not an instruction",
         ("member_a", "member_b"), before),
        ("enable-memo-two-members",
         (memo_dst(True, [(a, True), (b, True)]),),
         True, None, ("member_a", "member_b"), memo_on),
        ("enable-memo-again-other-pair",
         (memo_dst(True, [(b, True), (c, True)]),),
         True, None, ("member_b", "member_c"), memo_on),
        ("enable-memo-trailing-byte-two-members",
         (memo_dst(True, [(a, True), (c, True)],
                   data=bytes([30, 0, 0])),),
         True, None, ("member_a", "member_c"), memo_on),
        ("transfer-checked-no-memo",
         (into_dst(MC_REFUSAL_AMOUNT),),
         False, no_memo, ("holder",), memo_on),
        ("transfer-checked-memo-after",
         (into_dst(MC_REFUSAL_AMOUNT),
          memo_instruction(b"too late",
                           [(holder, True)])),
         False, no_memo, ("holder",), memo_on),
        ("transfer-checked-memo-not-immediate",
         (memo_instruction(b"separated",
                           [(holder, True)]),
          (chain.b58decode(SYSTEM_PROGRAM),
           [(payer, True, True), (mallory, False, True)],
           struct.pack("<IQ", 2, 1)),
          into_dst(MC_REFUSAL_AMOUNT)),
         False, no_memo, ("holder",), memo_on),
        ("transfer-checked-empty-memo",
         (memo_instruction(b"", [(holder, True)]),
          into_dst(MC_EMPTY_MEMO_AMOUNT)),
         True, None, ("holder",), after_empty),
        ("transfer-plain-no-memo",
         ((chain.b58decode(
             behavior.TOKEN_2022_PROGRAM_ID),
           [(src, False, True), (dst, False, True),
            (holder, True, False)],
           bytes([3]) + struct.pack(
               "<Q", MC_REFUSAL_AMOUNT)),),
         False, no_memo, ("holder",), after_empty),
        ("transfer-plain-zero-account-memo",
         (memo_instruction(b"incoming"),
          (chain.b58decode(
              behavior.TOKEN_2022_PROGRAM_ID),
           [(src, False, True), (dst, False, True),
            (holder, True, False)],
           bytes([3]) + struct.pack(
               "<Q", MC_PLAIN_MEMO_AMOUNT))),
         True, None, ("holder",), after_plain),
        ("mint-to-memo-destination-no-memo",
         ((chain.b58decode(
             behavior.TOKEN_2022_PROGRAM_ID),
           [(mint, False, True), (dst, False, True),
            (payer, True, False)],
           bytes([7]) + struct.pack(
               "<Q", MC_MINT_TO_AMOUNT)),),
         True, None, (), after_mint),
        ("transfer-out-of-memo-destination-no-memo",
         (checked(dst, src, multisig,
                  [(a, True), (b, True)],
                  MC_TRANSFER_OUT_AMOUNT),),
         True, None, ("member_a", "member_b"), after_out),
        ("approve-delegate",
         (multisig_approve_instruction(
             src, delegate, holder, MC_APPROVED_AMOUNT,
             behavior.TOKEN_2022_PROGRAM_ID),),
         True, None, ("holder",), approved),
        ("delegate-transfer-no-memo",
         (checked(src, dst, delegate, [],
                  MC_DELEGATE_AMOUNT,
                  authority_signer=True),),
         False, no_memo, ("delegate",), approved),
        ("delegate-transfer-with-memo",
         (memo_instruction(b"delegated"),
          checked(src, dst, delegate, [],
                  MC_DELEGATE_AMOUNT,
                  authority_signer=True)),
         True, None, ("delegate",), after_delegate),
        ("disable-memo-one-member",
         (memo_dst(False, [(c, True)]),),
         False, threshold, ("member_c",), after_delegate),
        ("disable-memo-two-members",
         (memo_dst(False, [(a, True), (c, True)]),),
         True, None, ("member_a", "member_c"), memo_off),
        ("transfer-no-memo-after-disable",
         (into_dst(MC_AFTER_DISABLE_AMOUNT),),
         True, None, ("holder",), after_disable),
        ("disable-memo-again-two-members",
         (memo_dst(False, [(b, True), (c, True)]),),
         True, None, ("member_b", "member_c"),
         after_disable),
        ("enable-cpi-guard-destination-one-member",
         (guard_dst_ix(True, [(a, True)]),),
         False, threshold, ("member_a",), after_disable),
        ("enable-cpi-guard-invalid-subdiscriminant",
         (guard_dst_ix(True, [(a, True), (b, True)],
                       data=bytes([34, 2])),),
         False, "sub-discriminant 2 is not an instruction",
         ("member_a", "member_b"), after_disable),
        ("enable-cpi-guard-destination-two-members",
         (guard_dst_ix(True, [(a, True), (b, True)]),),
         True, None, ("member_a", "member_b"), guard_dst),
        ("enable-cpi-guard-trailing-byte-two-members",
         (guard_dst_ix(True, [(b, True), (c, True)],
                       data=bytes([34, 0, 0])),),
         True, None, ("member_b", "member_c"), guard_dst),
        ("transfer-into-cpi-guard-destination-direct",
         (into_dst(MC_INTO_GUARD_AMOUNT),),
         True, None, ("holder",), after_into_guard),
        ("disable-cpi-guard-destination-one-member",
         (guard_dst_ix(False, [(b, True)]),),
         False, threshold, ("member_b",), after_into_guard),
        ("disable-cpi-guard-destination-two-members",
         (guard_dst_ix(False, [(a, True), (c, True)]),),
         True, None, ("member_a", "member_c"),
         guard_dst_off),
        ("enable-cpi-guard-source-unsigned",
         (cpi_guard_instruction(src, holder, [], True),),
         False, "the owner account does not sign",
         (), guard_dst_off),
        ("enable-cpi-guard-source-wrong-authority",
         (cpi_guard_instruction(
             src, mallory, [], True,
             authority_signer=True),),
         False, "the signer is not the account owner",
         ("mallory",), guard_dst_off),
        ("enable-cpi-guard-source",
         (cpi_guard_instruction(
             src, holder, [], True,
             authority_signer=True),),
         True, None, ("holder",), guard_src),
        ("transfer-from-cpi-guard-source-direct",
         (into_dst(MC_FROM_GUARD_AMOUNT),),
         True, None, ("holder",), after_from_guard),
        ("approve-from-cpi-guard-source-direct",
         (multisig_approve_instruction(
             src, delegate, holder, MC_REAPPROVED_AMOUNT,
             behavior.TOKEN_2022_PROGRAM_ID),),
         True, None, ("holder",), reapproved),
        ("delegate-transfer-from-cpi-guard-source-direct",
         (checked(src, dst, delegate, [],
                  MC_GUARD_DELEGATE_AMOUNT,
                  authority_signer=True),),
         True, None, ("delegate",), after_guard_delegate),
        ("burn-from-cpi-guard-source-direct",
         (multisig_burn_instruction(
             src, mint, holder, [], MC_BURN_AMOUNT,
             behavior.TOKEN_2022_PROGRAM_ID,
             authority_signer=True),),
         True, None, ("holder",), after_burn),
        ("rotate-owner-while-cpi-guard-locked",
         (multisig_set_authority_instruction(
             src, holder, [], 2, new_holder,
             behavior.TOKEN_2022_PROGRAM_ID,
             authority_signer=True),),
         False, "the CPI guard lock refuses owner "
                "rotation even direct",
         ("holder",), after_burn),
        ("disable-cpi-guard-source",
         (cpi_guard_instruction(
             src, holder, [], False,
             authority_signer=True),),
         True, None, ("holder",), guard_src_off),
        ("rotate-owner-after-disable",
         (multisig_set_authority_instruction(
             src, holder, [], 2, new_holder,
             behavior.TOKEN_2022_PROGRAM_ID,
             authority_signer=True),),
         True, None, ("holder",), rotated),
        ("enable-cpi-guard-source-by-former-owner",
         (cpi_guard_instruction(
             src, holder, [], True,
             authority_signer=True),),
         False, "the former owner no longer holds the "
                "account",
         ("holder",), rotated),
        ("enable-cpi-guard-source-by-new-owner",
         (cpi_guard_instruction(
             src, new_holder, [], True,
             authority_signer=True),),
         True, None, ("new_holder",), guard_src_new),
        ("enable-memo-plain-account-no-space",
         (memo_transfer_instruction(
             plain, holder, [], True,
             authority_signer=True),),
         False, no_space, ("holder",), guard_src_new),
        ("enable-cpi-guard-plain-account-no-space",
         (cpi_guard_instruction(
             plain, holder, [], True,
             authority_signer=True),),
         False, no_space, ("holder",), guard_src_new),
        ("enable-memo-destination-ata-no-space",
         (memo_transfer_instruction(
             dest_ata, wallet, [], True,
             authority_signer=True),),
         False, no_space, ("wallet",), guard_src_new),
        ("enable-cpi-guard-destination-ata-no-space",
         (cpi_guard_instruction(
             dest_ata, wallet, [], True,
             authority_signer=True),),
         False, no_space, ("wallet",), guard_src_new),
        ("recover-nested-cpi",
         (recover_nested_instruction(
             nested, mint, dest_ata, owner_ata,
             owner_mint, wallet,
             behavior.TOKEN_2022_PROGRAM_ID),),
         True, None, ("wallet",), recovered),
        ("recover-nested-again",
         (recover_nested_instruction(
             nested, mint, dest_ata, owner_ata,
             owner_mint, wallet,
             behavior.TOKEN_2022_PROGRAM_ID),),
         False, "the nested account is already closed",
         ("wallet",), recovered),
    ]


def _multisig_memo_cpi_guard_leg(url, payer):
    """Token-2022 MemoTransfer and CpiGuard under a
    2-of-3 multisig destination owner.

    Setup creates and initializes the multisig, the
    extension-free mint (the validator payer is mint
    authority, no freeze authority), the 176-byte
    source and destination accounts and a 165-byte
    plain account, a second mint whose ATA owns the
    nested ATA for the first mint, and the wallet's
    destination ATA; both mints' accounts are funded
    to the modeled amounts. The
    multisig_memo_cpi_guard_cases sequence then runs
    as signed transactions with the validator payer as
    fee payer; bytes and lamports of every watched
    account are read back after every case and compared
    to the exact modeled state, refusals included.
    Genesis preload of the pinned Token-2022, Memo, and
    Associated Token bytes, as in the other legs; not
    an audit."""
    token_key = chain.b58decode(behavior.TOKEN_2022_PROGRAM_ID)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    ata_key = chain.b58decode(ATA_PROGRAM_ID)

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-multisig-memo-cpi-guard-{name}"
            .encode()).digest())

    member_kps = {role: throwaway(role.replace("_", "-"))
                  for role in ("member_a", "member_b",
                               "member_c")}
    holder = throwaway("holder")
    mallory = throwaway("mallory")
    delegate = throwaway("delegate")
    new_holder = throwaway("new-holder")
    wallet = throwaway("wallet")
    account_kps = {
        role: throwaway(role.replace("_", "-"))
        for role in ("multisig", "mint", "src", "dst",
                     "plain", "owner_mint")}
    multisig = account_kps["multisig"].pubkey
    mint = account_kps["mint"].pubkey
    src = account_kps["src"].pubkey
    dst = account_kps["dst"].pubkey
    plain = account_kps["plain"].pubkey
    owner_mint = account_kps["owner_mint"].pubkey
    members = [member_kps[role].pubkey for role in
               ("member_a", "member_b", "member_c")]
    owner_ata, _bump = ata_address(
        wallet.pubkey, owner_mint,
        behavior.TOKEN_2022_PROGRAM_ID)
    nested, _bump = ata_address(
        owner_ata, mint, behavior.TOKEN_2022_PROGRAM_ID)
    dest_ata, _bump = ata_address(
        wallet.pubkey, mint, behavior.TOKEN_2022_PROGRAM_ID)
    addresses = {
        "multisig": multisig, "mint": mint, "src": src,
        "dst": dst, "plain": plain, "owner_mint": owner_mint,
        "owner_ata": owner_ata, "nested": nested,
        "dest_ata": dest_ata, "holder": holder.pubkey,
        "mallory": mallory.pubkey,
        "delegate": delegate.pubkey,
        "new_holder": new_holder.pubkey,
        "wallet": wallet.pubkey, "payer": payer.pubkey,
        **{role: kp.pubkey for role, kp in member_kps.items()}}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    spaces = {"multisig": MULTISIG_LEN,
              "mint": behavior.MINT_LEN,
              "src": MC_ACCOUNT_LEN, "dst": MC_ACCOUNT_LEN,
              "plain": MC_PLAIN_LEN,
              "owner_mint": behavior.MINT_LEN}
    rents = {}
    for role, kp in account_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [spaces[role]])
        rents[role] = rent
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, spaces[role])
            + token_key)])
    ata_rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [MC_ATA_LEN])
    send_step("initialize-multisig", [payer], [
        initialize_multisig_instruction(
            multisig, members, MULTISIG_M,
            behavior.TOKEN_2022_PROGRAM_ID)])
    for step, mint_pubkey in (("initialize-mint", mint),
                              ("initialize-owner-mint",
                               owner_mint)):
        send_step(step, [payer], [
            initialize_mint2_instruction(
                mint_pubkey, behavior.DECIMALS, payer.pubkey,
                None, behavior.TOKEN_2022_PROGRAM_ID)])
    for step, account, owner in (
            ("initialize-src", src, holder.pubkey),
            ("initialize-dst", dst, multisig),
            ("initialize-plain", plain, holder.pubkey)):
        send_step(step, [payer], [
            initialize_account3_instruction(
                account, mint, owner,
                behavior.TOKEN_2022_PROGRAM_ID)])
    for step, address, owner, ata_mint in (
            ("create-owner-ata", owner_ata, wallet.pubkey,
             owner_mint),
            ("create-nested-ata", nested, owner_ata, mint),
            ("create-destination-ata", dest_ata,
             wallet.pubkey, mint)):
        send_step(step, [payer], [(
            ata_key,
            [(payer.pubkey, True, True),
             (address, False, True), (owner, False, False),
             (ata_mint, False, False),
             (system_key, False, False),
             (token_key, False, False)],
            b"\x00")])

    def mint_to(step, mint_pubkey, dest, amount):
        send_step(step, [payer], [(
            token_key,
            [(mint_pubkey, False, True), (dest, False, True),
             (payer.pubkey, True, False)],
            bytes([7]) + struct.pack("<Q", amount))])

    mint_to("mint-src", mint, src, MC_SRC_AMOUNT)
    mint_to("mint-dst", mint, dst, MC_DST_AMOUNT_BEFORE)
    mint_to("mint-owner-ata", owner_mint, owner_ata,
            MC_OWNER_ATA_AMOUNT)
    mint_to("mint-nested", mint, nested, MC_NESTED_AMOUNT)
    mint_to("mint-destination-ata", mint, dest_ata,
            MC_DEST_ATA_AMOUNT_BEFORE)

    def ata_bytes(ata_mint, owner, amount):
        return (behavior.encode_account({
                    "initialized": True, "mint": ata_mint,
                    "owner": owner, "amount": amount,
                    "delegate": None, "state": 1,
                    "is_native": None, "delegated_amount": 0,
                    "close_authority": None})
                + bytes([2]) + struct.pack("<HH", 7, 0))

    def modeled_state(model):
        dst_extensions = []
        if model["memo_dst"] is not None:
            dst_extensions.append((8, model["memo_dst"]))
        if model["cpi_dst"] is not None:
            dst_extensions.append((11, model["cpi_dst"]))
        src_extensions = []
        if model["cpi_src"] is not None:
            src_extensions.append((11, model["cpi_src"]))
        src_owner = (holder.pubkey
                     if model["src_owner"] == "holder"
                     else new_holder.pubkey)
        return {
            "multisig": multisig_bytes(MULTISIG_M, members),
            "mint": behavior.encode_mint({
                "initialized": True,
                "decimals": behavior.DECIMALS,
                "supply": model["supply"],
                "mint_authority": payer.pubkey,
                "freeze_authority": None}),
            "src": memo_cpi_account_bytes(
                mint, src_owner, model["src_amount"],
                delegate.pubkey
                if model["delegated_amount"] else None,
                model["delegated_amount"], src_extensions),
            "dst": memo_cpi_account_bytes(
                mint, multisig, model["dst_amount"], None, 0,
                dst_extensions),
            "plain": behavior.encode_account({
                "initialized": True, "mint": mint,
                "owner": holder.pubkey, "amount": 0,
                "delegate": None, "state": 1,
                "is_native": None, "delegated_amount": 0,
                "close_authority": None}),
            "owner_mint": behavior.encode_mint({
                "initialized": True,
                "decimals": behavior.DECIMALS,
                "supply": MC_OWNER_ATA_AMOUNT,
                "mint_authority": payer.pubkey,
                "freeze_authority": None}),
            "owner_ata": ata_bytes(owner_mint, wallet.pubkey,
                                   MC_OWNER_ATA_AMOUNT),
            "nested": None if model["nested_closed"]
                      else ata_bytes(mint, owner_ata,
                                     model["nested_amount"]),
            "dest_ata": ata_bytes(
                mint, wallet.pubkey,
                model["dest_ata_amount"]),
            "wallet": b"" if model["wallet_rent"] else None,
        }

    def modeled_lamports(model):
        return {**rents, "owner_ata": ata_rent,
                "nested": 0 if model["nested_closed"]
                          else ata_rent,
                "dest_ata": ata_rent,
                "wallet": ata_rent if model["wallet_rent"]
                          else 0}

    watched = {"multisig": multisig, "mint": mint, "src": src,
               "dst": dst, "plain": plain,
               "owner_mint": owner_mint,
               "owner_ata": owner_ata, "nested": nested,
               "dest_ata": dest_ata, "wallet": wallet.pubkey}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    cases = multisig_memo_cpi_guard_cases(addresses)
    pre_model = cases[0][5]
    signer_kps = {**member_kps, "holder": holder,
                  "mallory": mallory, "delegate": delegate,
                  "new_holder": new_holder, "wallet": wallet}
    previous = snapshot()
    pre_state_match = all(
        previous[role]
        == (modeled_lamports(pre_model)[role],
            modeled_state(pre_model)[role])
        for role in watched)
    rows = []
    final_model = pre_model
    for label, instructions, expect_ok, reason, signers, \
            model in cases:
        sig, status = _send(
            url, payer,
            [payer] + [signer_kps[role] for role in signers],
            list(instructions))
        err = status.get("err")
        after = snapshot()
        expected = modeled_state(model)
        expected_lamports = modeled_lamports(model)
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "signers": list(signers),
            "instruction_count": len(instructions),
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "unchanged": after == previous,
            "state_match": all(
                after[role][1] == expected[role]
                for role in watched),
            "lamports_match": all(
                after[role][0] == expected_lamports[role]
                for role in watched),
            "model": model,
            "evidence": _tx_evidence(url, sig),
        })
        previous = after
        final_model = model
    final = previous
    dst_decoded = memo_cpi_decode(final["dst"][1]) or {}
    src_decoded = memo_cpi_decode(final["src"][1]) or {}
    leg = {
        "note": "pinned Token-2022, Memo, and Associated "
                "Token bytes preloaded at their canonical "
                "ids, as in the token legs; the destination "
                "is a 176-byte account owned by a 2-of-3 "
                "multisig carrying MemoTransfer (type 8) "
                "and CpiGuard (type 11) one-byte bool TLVs, "
                "the source a 176-byte holder account "
                "carrying CpiGuard. Required memos move "
                "only at two distinct members, refuse "
                "checked, plain, and delegate transfers in "
                "without an immediately preceding Memo "
                "instruction (empty and zero-account memos "
                "count, a separated or following memo does "
                "not), and do not gate MintTo in or "
                "transfers out. The CPI guard lock does "
                "not block direct transfer in or out, "
                "approve, delegate transfer, or burn, but "
                "refuses owner rotation while locked; "
                "after disabling, rotation succeeds and "
                "only the new owner re-locks. Neither "
                "enable reallocates: a 165-byte account "
                "and the 170-byte destination ATA refuse "
                "both enables unchanged, so the "
                "RecoverNested CPI that follows cannot be "
                "memo-gated or guard-locked at its "
                "destination in this shape, and outgoing "
                "CPI blocking is not exercised. Freeze, "
                "thaw, and close under the lock and other "
                "extensions are not exercised; not an "
                "audit",
        "token_program_id": behavior.TOKEN_2022_PROGRAM_ID,
        "memo_program_id": memo_bridge.MEMO_PROGRAM_ID,
        "multisig_len": MULTISIG_LEN,
        "members": [chain.b58encode(m) for m in members],
        "multisig_account": chain.b58encode(multisig),
        "mint": chain.b58encode(mint),
        "src": chain.b58encode(src),
        "dst": chain.b58encode(dst),
        "plain": chain.b58encode(plain),
        "account_len": MC_ACCOUNT_LEN,
        "plain_len": MC_PLAIN_LEN,
        "ata_len": MC_ATA_LEN,
        "src_amount_after": final_model["src_amount"],
        "dst_amount_after": final_model["dst_amount"],
        "supply_after": final_model["supply"],
        "memo_dst_after": dst_decoded.get(8),
        "cpi_dst_after": dst_decoded.get(11),
        "cpi_src_after": src_decoded.get(11),
        "src_owner_after": chain.b58encode(
            (final["src"][1] or bytes(64))[32:64]),
        "new_holder": new_holder.address,
        "delegated_amount_after":
            final_model["delegated_amount"],
        "dst_tail_hex": (final["dst"][1] or b"")[
            behavior.ACCOUNT_LEN:].hex(),
        "src_tail_hex": (final["src"][1] or b"")[
            behavior.ACCOUNT_LEN:].hex(),
        "nested_closed": final_model["nested_closed"],
        "dest_ata_amount_after":
            final_model["dest_ata_amount"],
        "wallet_lamports_after": final["wallet"][0],
        "ata_rent_lamports": ata_rent,
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "bytes_match": {
            role: final[role][1]
            == modeled_state(final_model)[role]
            for role in watched},
        "multisig_decoded":
            multisig_decode(final["multisig"][1]),
        "mint_decoded": behavior.decode_mint(final["mint"][1]),
        "src_decoded": behavior.decode_account(final["src"][1]),
        "dst_decoded": behavior.decode_account(final["dst"][1]),
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                and r["state_match"]
                and r["lamports_match"] for r in rows)
        and all(r["unchanged"] for r in rows
                if not r["actual_ok"])
        and all(leg["bytes_match"].values()))
    return leg


# --- pinned RecoverNested extension-mint leg ----------------------
# The RecoverNested legs above run extension-free mints; this
# leg carries the interaction they cannot express: both mints
# are Token-2022 mints with a TransferFeeConfig extension, so
# every ATA is 182 bytes and the recovery's transfer CPI is
# charged the transfer fee, withheld in the destination.
# TransferFeeConfig only -- no PermanentDelegate -- and the
# fee config / withdraw-withheld authority is a separate
# throwaway key that never signs, so no sampled key can move
# the nested balance except RecoverNested itself. The nested
# amount is chosen so the fee is the basis points rounded up
# (2501 on 100003 at 250 bps), under the 4000 maximum-fee cap
# the multisig extension leg sampled, and the destination's
# pre-existing balance proves the recovered amount lands on
# top of it minus the fee, not as an overwrite. The nested
# account is funded by MintTo, which withholds nothing, so it
# closes with zero withheld; withdrawing or harvesting the
# destination's withheld fee is not exercised.
RECOVER_EXT_MINT_LEN = 278
RECOVER_EXT_NESTED_AMOUNT = 100_003


def transfer_fee_mint_bytes(mint_authority, fee_authority,
                            supply, epoch):
    """Exact modeled bytes of a TransferFeeConfig-only
    mint. Pure. The 82-byte base mint, padding to 165,
    account type 1, then the TransferFeeConfig TLV (both
    authorities the fee authority, nothing withheld on
    the mint itself, older and newer fees both stamped
    with the initialization epoch): 278 bytes, no
    PermanentDelegate tail."""
    fee = struct.pack("<QQH", epoch, EXT_FEE_MAXIMUM,
                      EXT_FEE_BASIS_POINTS)
    return (behavior.encode_mint({
                "initialized": True,
                "decimals": behavior.DECIMALS,
                "supply": supply,
                "mint_authority": mint_authority,
                "freeze_authority": None})
            + bytes(behavior.ACCOUNT_LEN - behavior.MINT_LEN)
            + bytes([1])
            + struct.pack("<HH", 1, 108)
            + fee_authority + fee_authority
            + struct.pack("<Q", 0)
            + fee + fee)


def _recover_nested_extension_leg(url, payer):
    """Recover a funded nested ATA whose mints carry a
    TransferFeeConfig extension, on the validator.

    Setup creates two 278-byte extension mints (fee
    config initialized before InitializeMint2, the
    validator payer mint authority, no freeze authority)
    and three 182-byte ATAs through the pinned programs
    (owner ATA for the wallet, nested ATA owned by the
    owner ATA, destination ATA for the wallet), funds
    each with a distinct modeled balance, then runs the
    same recover_nested_cases sequence as the
    extension-free legs. Bytes and lamports of the
    nested, destination, and owner ATAs, both mints, and
    the wallet's lamports are read back after every
    case: refusals must leave the snapshot identical,
    and the recovery must close the nested account, add
    its balance minus the withheld transfer fee onto the
    destination's exact modeled bytes (withheld fee in
    its TransferFeeAmount tail), leave the owner ATA
    and both mints byte-identical, and move the nested
    rent to the wallet. The fee fields are stamped with
    the epoch read before each mint initializes, so the
    mint byte comparison stays exact on either backend.
    Genesis preload of the pinned Associated Token and
    Token-2022 bytes, as in the other legs; not an
    audit."""
    ata_key = chain.b58decode(ATA_PROGRAM_ID)
    token_key = chain.b58decode(
        behavior.TOKEN_2022_PROGRAM_ID)
    system_key = chain.b58decode(SYSTEM_PROGRAM)

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-recover-nested-extension-{name}"
            .encode()).digest())

    wallet = throwaway("wallet")
    mallory = throwaway("mallory")
    fee_authority = throwaway("fee-authority")
    mint_kps = {"owner_mint": throwaway("owner-mint"),
                "nested_mint": throwaway("nested-mint")}
    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    send_step("fund-wallet", [payer], [(
        system_key,
        [(payer.pubkey, True, True),
         (wallet.pubkey, False, True)],
        struct.pack("<IQ", 2, 1_000_000))])
    fee_epochs = {}
    for role, kp in mint_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [RECOVER_EXT_MINT_LEN])
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, RECOVER_EXT_MINT_LEN)
            + token_key)])
        fee_epochs[role] = _rpc(
            url, "getEpochInfo", [])["epoch"]
        send_step(f"initialize-transfer-fee-config-{role}",
                  [payer], [
                      initialize_transfer_fee_config_instruction(
                          kp.pubkey, fee_authority.pubkey,
                          fee_authority.pubkey)])
        send_step(f"initialize-{role}", [payer], [
            initialize_mint2_instruction(
                kp.pubkey, behavior.DECIMALS, payer.pubkey,
                None, behavior.TOKEN_2022_PROGRAM_ID)])
    owner_mint = mint_kps["owner_mint"].pubkey
    nested_mint = mint_kps["nested_mint"].pubkey
    owner_ata, _bump = ata_address(
        wallet.pubkey, owner_mint,
        behavior.TOKEN_2022_PROGRAM_ID)
    nested, _bump = ata_address(
        owner_ata, nested_mint,
        behavior.TOKEN_2022_PROGRAM_ID)
    destination, _bump = ata_address(
        wallet.pubkey, nested_mint,
        behavior.TOKEN_2022_PROGRAM_ID)
    for step, address, owner, mint in (
            ("create-owner-ata", owner_ata, wallet.pubkey,
             owner_mint),
            ("create-nested-ata", nested, owner_ata,
             nested_mint),
            ("create-destination-ata", destination,
             wallet.pubkey, nested_mint)):
        send_step(step, [payer], [(
            ata_key,
            [(payer.pubkey, True, True),
             (address, False, True),
             (owner, False, False),
             (mint, False, False),
             (system_key, False, False),
             (token_key, False, False)],
            b"\x00")])
    for step, mint, dest, amount in (
            ("mint-owner-amount", owner_mint, owner_ata,
             RECOVER_OWNER_AMOUNT),
            ("mint-nested-amount", nested_mint, nested,
             RECOVER_EXT_NESTED_AMOUNT),
            ("mint-destination-amount", nested_mint,
             destination, RECOVER_DESTINATION_AMOUNT)):
        send_step(step, [payer], [(
            token_key,
            [(mint, False, True), (dest, False, True),
             (payer.pubkey, True, False)],
            bytes([7]) + struct.pack("<Q", amount))])

    recovery_fee = extension_fee(RECOVER_EXT_NESTED_AMOUNT)
    expected_before = {
        "nested": extension_ata_bytes(
            nested_mint, owner_ata,
            RECOVER_EXT_NESTED_AMOUNT, 0),
        "destination": extension_ata_bytes(
            nested_mint, wallet.pubkey,
            RECOVER_DESTINATION_AMOUNT, 0),
        "owner_ata": extension_ata_bytes(
            owner_mint, wallet.pubkey,
            RECOVER_OWNER_AMOUNT, 0),
        "owner_mint": transfer_fee_mint_bytes(
            payer.pubkey, fee_authority.pubkey,
            RECOVER_OWNER_AMOUNT, fee_epochs["owner_mint"]),
        "nested_mint": transfer_fee_mint_bytes(
            payer.pubkey, fee_authority.pubkey,
            RECOVER_EXT_NESTED_AMOUNT
            + RECOVER_DESTINATION_AMOUNT,
            fee_epochs["nested_mint"]),
    }
    destination_after_amount = (
        RECOVER_DESTINATION_AMOUNT
        + RECOVER_EXT_NESTED_AMOUNT - recovery_fee)
    expected_destination_after = extension_ata_bytes(
        nested_mint, wallet.pubkey,
        destination_after_amount, recovery_fee)
    watched = {"nested": nested, "destination": destination,
               "owner_ata": owner_ata, "wallet": wallet.pubkey,
               "owner_mint": owner_mint,
               "nested_mint": nested_mint}

    def snapshot():
        return {role: _read_account(url, pubkey)
                for role, pubkey in watched.items()}

    before = snapshot()
    pre_state_match = all(
        before[role][1] == expected_before[role]
        for role in expected_before)
    addresses = {
        "nested": nested, "nested_mint": nested_mint,
        "destination": destination, "owner_ata": owner_ata,
        "owner_mint": owner_mint, "wallet": wallet.pubkey,
        "mallory": mallory.pubkey}
    rows = []
    signer_kps = {"wallet": wallet, "mallory": mallory}
    final = before
    for label, instruction, expect_ok, reason, signer in \
            recover_nested_cases(
                addresses, behavior.TOKEN_2022_PROGRAM_ID):
        signers = [payer] if signer == "none" else \
            [payer, signer_kps[signer]]
        sig, status = _send(url, payer, signers,
                            [instruction])
        err = status.get("err")
        after = snapshot()
        rows.append({
            "label": label,
            "expect_ok": expect_ok,
            "expect_reason": reason,
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "signer": signer,
            "unchanged": after == before,
            "evidence": _tx_evidence(url, sig),
        })
        if expect_ok:
            final = after
    success = rows[-1]
    cpi = success["evidence"]["cpi"]
    nested_lamports_before = before["nested"][0]
    wallet_delta = final["wallet"][0] - before["wallet"][0]
    destination_after = final["destination"][1]
    leg = {
        "note": "pinned Associated Token and Token-2022 "
                "bytes preloaded at their canonical ids, "
                "as in the ATA legs; both mints carry a "
                "TransferFeeConfig extension (no "
                "permanent delegate, fee authority a "
                "separate key that never signs), so the "
                "nested account's owner is the owner ATA "
                "(a PDA) and only RecoverNested can move "
                "its balance in this leg. The wallet "
                "signs every case it is named in and the "
                "fee payer is a separate key; the ATA "
                "program signs the transfer and close "
                "CPIs with the owner ATA's PDA seeds, "
                "and the transfer fee is withheld in "
                "the destination. Withdrawing or "
                "harvesting the withheld fee, a "
                "destination created by the recovery "
                "itself, a zero-balance nested account, "
                "and other extensions are not "
                "exercised; not an audit",
        "token_program_id": behavior.TOKEN_2022_PROGRAM_ID,
        "account_data_len": EXT_ATA_LEN,
        "mint_len": RECOVER_EXT_MINT_LEN,
        "fee_basis_points": EXT_FEE_BASIS_POINTS,
        "fee_maximum": EXT_FEE_MAXIMUM,
        "fee_epochs": fee_epochs,
        "extension_authority": fee_authority.address,
        "wallet": wallet.address,
        "wallet_signed": True,
        "owner_mint": chain.b58encode(owner_mint),
        "nested_mint": chain.b58encode(nested_mint),
        "owner_ata": chain.b58encode(owner_ata),
        "nested_ata": chain.b58encode(nested),
        "destination_ata": chain.b58encode(destination),
        "owner_amount": RECOVER_OWNER_AMOUNT,
        "nested_amount": RECOVER_EXT_NESTED_AMOUNT,
        "destination_amount_before":
            RECOVER_DESTINATION_AMOUNT,
        "recovery_fee": recovery_fee,
        "destination_amount_after":
            destination_after_amount,
        "destination_withheld_before": 0,
        "destination_withheld_after": recovery_fee,
        "setup": setup,
        "pre_state_match": pre_state_match,
        "cases": rows,
        "nested_closed": final["nested"] == (0, None),
        "nested_lamports_before": nested_lamports_before,
        "wallet_lamports_delta": wallet_delta,
        "destination_bytes_match":
            destination_after == expected_destination_after,
        "destination_decoded": behavior.decode_account(
            destination_after) if destination_after else None,
        "nested_tail_hex_before":
            before["nested"][1][behavior.ACCOUNT_LEN:].hex()
            if before["nested"][1] else None,
        "destination_tail_hex":
            destination_after[behavior.ACCOUNT_LEN:].hex()
            if destination_after else None,
        "expected_destination_tail_hex":
            expected_destination_after[
                behavior.ACCOUNT_LEN:].hex(),
        "owner_ata_unchanged":
            final["owner_ata"] == before["owner_ata"]
            and final["owner_ata"][1]
            == expected_before["owner_ata"],
        "mints_unchanged":
            final["owner_mint"] == before["owner_mint"]
            and final["nested_mint"] == before["nested_mint"],
        "mint_bytes_match": {
            role: final[role][1] == expected_before[role]
            for role in ("owner_mint", "nested_mint")},
        "cpi_max_depth": cpi["max_depth"],
        "cpi_inner_program_ids": cpi["inner_program_ids"],
        "inner_instruction_count":
            success["evidence"]["inner_instruction_count"],
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and pre_state_match
        and all(r["actual_ok"] == r["expect_ok"]
                for r in rows)
        and all(r["unchanged"] for r in rows[:-1])
        and not success["unchanged"]
        and leg["nested_closed"]
        and wallet_delta == nested_lamports_before > 0
        and leg["destination_bytes_match"]
        and leg["owner_ata_unchanged"]
        and leg["mints_unchanged"]
        and all(leg["mint_bytes_match"].values())
        and cpi["max_depth"] == 2
        and cpi["inner_program_ids"]
            == [behavior.TOKEN_2022_PROGRAM_ID]
        and leg["inner_instruction_count"] == 2)
    return leg


# --- pinned RecoverNested destination/zero-balance legs -----------
# The RecoverNested legs above recover into a destination
# ATA that already holds a balance; these legs sample
# what the destination's starting state and a zero
# nested balance change, against each pinned token
# program in turn. Five scenarios per leg, each on a
# fresh wallet (so fresh owner, nested, and destination
# ATAs) sharing two extension-free mints. The observed
# behavior of the pinned bytes: RecoverNested does not
# create the destination. Its account list carries no
# system program, and with no destination account --
# nonexistent, or lamports sitting at the address with
# no token account -- the recovery is refused with
# every watched account unchanged, the token transfer
# CPI attempted and refused inside it (one inner
# instruction), even when the nested balance is zero:
# the zero transfer is not skipped. Creating the
# destination ATA first (a plain Create, which also
# succeeds over the lamport-funded address and keeps
# those lamports) makes the same recovery succeed into
# the zero-balance destination. A zero-balance nested
# account recovering into an existing destination still
# runs both CPIs -- a zero transfer, then the close --
# leaves the destination balance exactly as it was, and
# moves the nested rent to the wallet. Recovering again
# after the close is refused IllegalOwner, unchanged,
# with no CPI at all. The missing-destination error
# kind is the token program's own: InvalidAccountData
# from SPL Token, IncorrectProgramId from Token-2022.
RECOVER_DESTINATION_FUNDED_LAMPORTS = 3_000_000


def recover_nested_destination_scenarios(
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Scenario specs for the destination legs. Pure.

    Each scenario: name, nested_amount,
    destination_mode ("nonexistent", "lamport_funded",
    or "pre_created"), destination_amount (the
    destination balance at the first recovery attempt;
    zero unless pre-created holding a balance), and
    steps of {label, action, expect_ok, error_kind,
    inner_instructions, reason}. action is "recover"
    (the correct RecoverNested instruction, wallet
    signed) or "create_destination" (a plain ATA
    Create for the destination, fee payer signed).
    inner_instructions is the expected CPI count where
    the shape pins it -- two for a successful recovery
    (transfer, then close, zero amount included), one
    for a missing-destination refusal (the refused
    transfer), zero for a re-recovery after the close
    -- and None for a Create, whose inner count is the
    ATA leg's surface, not this one's. Exactly one
    recovery per scenario succeeds, and it closes the
    nested account."""
    missing_kind = (
        "IncorrectProgramId"
        if token_program_id
        == behavior.TOKEN_2022_PROGRAM_ID
        else "InvalidAccountData")

    def recover(label, expect_ok, error_kind, inner,
                reason=None):
        return {"label": label, "action": "recover",
                "expect_ok": expect_ok,
                "error_kind": error_kind,
                "inner_instructions": inner,
                "reason": reason}

    def create(label):
        return {"label": label,
                "action": "create_destination",
                "expect_ok": True, "error_kind": None,
                "inner_instructions": None,
                "reason": None}

    missing_reason = (
        "the destination ATA does not exist and "
        "RecoverNested does not create it")
    again_reason = (
        "the nested account is already closed")
    return [
        {"name": "funded-nested-no-destination",
         "nested_amount": RECOVER_NESTED_AMOUNT,
         "destination_mode": "nonexistent",
         "destination_amount": 0,
         "steps": [
             recover("recover-no-destination", False,
                     missing_kind, 1, missing_reason),
             create("create-destination"),
             recover("recover-into-zero-destination",
                     True, None, 2),
             recover("recover-again-after-close", False,
                     "IllegalOwner", 0, again_reason)]},
        {"name": "funded-nested-funded-destination-address",
         "nested_amount": RECOVER_NESTED_AMOUNT,
         "destination_mode": "lamport_funded",
         "destination_amount": 0,
         "steps": [
             recover("recover-funded-destination-address",
                     False, missing_kind, 1,
                     "lamports at the destination address "
                     "are not a token account, and "
                     "RecoverNested does not create one "
                     "over them"),
             create("create-destination-over-funded-address"),
             recover("recover-into-created-destination",
                     True, None, 2)]},
        {"name": "funded-nested-zero-destination",
         "nested_amount": RECOVER_NESTED_AMOUNT,
         "destination_mode": "pre_created",
         "destination_amount": 0,
         "steps": [
             recover("recover-into-pre-created-zero-"
                     "destination", True, None, 2)]},
        {"name": "zero-nested-no-destination",
         "nested_amount": 0,
         "destination_mode": "nonexistent",
         "destination_amount": 0,
         "steps": [
             recover("recover-zero-no-destination", False,
                     missing_kind, 1,
                     "a zero nested balance still attempts "
                     "the transfer CPI, so the missing "
                     "destination refuses it too"),
             create("create-destination"),
             recover("recover-zero-into-zero-destination",
                     True, None, 2)]},
        {"name": "zero-nested-funded-destination",
         "nested_amount": 0,
         "destination_mode": "pre_created",
         "destination_amount": RECOVER_DESTINATION_AMOUNT,
         "steps": [
             recover("recover-zero-into-funded-"
                     "destination", True, None, 2),
             recover("recover-again-after-close", False,
                     "IllegalOwner", 0, again_reason)]},
    ]


def _recover_nested_destination_leg(
        url, payer,
        token_program_id=behavior.TOKEN_PROGRAM_ID):
    """RecoverNested destination/zero-balance shapes on
    the validator, against one pinned token program.

    Setup creates two extension-free mints once, then
    per scenario a fresh wallet with its owner ATA
    (funded RECOVER_OWNER_AMOUNT, so a recovery that
    touched it would show), the nested ATA funded to
    the scenario amount (zero included: created, never
    minted to), and the destination in the scenario's
    starting state. Bytes and lamports of the nested,
    destination, and owner ATAs, both mints, and the
    wallet are read back after every step and compared
    to the exact modeled state: refusals must leave
    the snapshot identical, a Create must land the
    modeled zero-balance destination (keeping any
    lamports already at the address), and the one
    successful recovery must close the nested account,
    land its full balance on the destination's exact
    modeled bytes, leave the owner ATA and both mints
    untouched, and move the nested rent to the wallet.
    Genesis preload of the pinned Associated Token and
    token bytes, as in the other legs; not an audit."""
    ata_key = chain.b58decode(ATA_PROGRAM_ID)
    token_key = chain.b58decode(token_program_id)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    suffix = "-2022" if is_2022 else ""

    def throwaway(name):
        return Keypair(hashlib.sha256(
            f"meridian-recover-nested-destination{suffix}"
            f"-{name}".encode()).digest())

    setup = []

    def send_step(step, signers, instructions):
        sig, status = _send(url, payer, signers, instructions)
        setup.append({"step": step, "sig": sig,
                      "err": status.get("err")})
        return status.get("err")

    mint_kps = {"owner_mint": throwaway("owner-mint"),
                "nested_mint": throwaway("nested-mint")}
    for role, kp in mint_kps.items():
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [behavior.MINT_LEN])
        send_step(f"create-{role}", [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, behavior.MINT_LEN)
            + token_key)])
        send_step(f"initialize-{role}", [payer], [(
            token_key, [(kp.pubkey, False, True)],
            bytes([20, behavior.DECIMALS]) + payer.pubkey
            + b"\x00")])
    owner_mint = mint_kps["owner_mint"].pubkey
    nested_mint = mint_kps["nested_mint"].pubkey
    expected_tail = (bytes([2]) + struct.pack("<HH", 7, 0)
                     if is_2022 else b"")
    account_len = behavior.ACCOUNT_LEN + len(expected_tail)
    ata_rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [account_len])

    def modeled(mint, owner, amount):
        return behavior.encode_account({
            "initialized": True, "mint": mint, "owner": owner,
            "amount": amount, "delegate": None, "state": 1,
            "is_native": None, "delegated_amount": 0,
            "close_authority": None}) + expected_tail

    def create_ata_instruction(address, owner, mint):
        return (ata_key,
                [(payer.pubkey, True, True),
                 (address, False, True),
                 (owner, False, False),
                 (mint, False, False),
                 (system_key, False, False),
                 (token_key, False, False)],
                b"\x00")

    def mint_to_instruction(mint, dest, amount):
        return (token_key,
                [(mint, False, True), (dest, False, True),
                 (payer.pubkey, True, False)],
                bytes([7]) + struct.pack("<Q", amount))

    rows = []
    summaries = []
    for spec in recover_nested_destination_scenarios(
            token_program_id):
        name = spec["name"]
        wallet = throwaway(f"{name}-wallet")
        send_step(f"{name}-fund-wallet", [payer], [(
            system_key,
            [(payer.pubkey, True, True),
             (wallet.pubkey, False, True)],
            struct.pack("<IQ", 2, 1_000_000))])
        owner_ata, _bump = ata_address(
            wallet.pubkey, owner_mint, token_program_id)
        nested, _bump = ata_address(
            owner_ata, nested_mint, token_program_id)
        destination, _bump = ata_address(
            wallet.pubkey, nested_mint, token_program_id)
        send_step(f"{name}-create-owner-ata", [payer], [
            create_ata_instruction(
                owner_ata, wallet.pubkey, owner_mint)])
        send_step(f"{name}-create-nested-ata", [payer], [
            create_ata_instruction(
                nested, owner_ata, nested_mint)])
        send_step(f"{name}-mint-owner-amount", [payer], [
            mint_to_instruction(
                owner_mint, owner_ata, RECOVER_OWNER_AMOUNT)])
        if spec["nested_amount"]:
            send_step(f"{name}-mint-nested-amount", [payer], [
                mint_to_instruction(
                    nested_mint, nested,
                    spec["nested_amount"])])
        if spec["destination_mode"] == "pre_created":
            send_step(f"{name}-create-destination-ata",
                      [payer], [
                          create_ata_instruction(
                              destination, wallet.pubkey,
                              nested_mint)])
            if spec["destination_amount"]:
                send_step(
                    f"{name}-mint-destination-amount",
                    [payer], [
                        mint_to_instruction(
                            nested_mint, destination,
                            spec["destination_amount"])])
        elif spec["destination_mode"] == "lamport_funded":
            send_step(f"{name}-fund-destination-address",
                      [payer], [(
                          system_key,
                          [(payer.pubkey, True, True),
                           (destination, False, True)],
                          struct.pack(
                              "<IQ", 2,
                              RECOVER_DESTINATION_FUNDED_LAMPORTS))])

        # Exact modeled state at the first step, then
        # updated step by step as the modeled outcome
        # lands. Mint bytes are not modeled (supply is
        # shared across scenarios); the mints enter the
        # snapshot as read, so a step that changed them
        # still breaks the comparison.
        if spec["destination_mode"] == "nonexistent":
            destination_state = (0, None)
        elif spec["destination_mode"] == "lamport_funded":
            destination_state = (
                RECOVER_DESTINATION_FUNDED_LAMPORTS, b"")
        else:
            destination_state = (
                ata_rent,
                modeled(nested_mint, wallet.pubkey,
                        spec["destination_amount"]))
        watched = {"nested": nested,
                   "destination": destination,
                   "owner_ata": owner_ata,
                   "wallet": wallet.pubkey,
                   "owner_mint": owner_mint,
                   "nested_mint": nested_mint}

        def snapshot(watched=watched):
            return {role: _read_account(url, pubkey)
                    for role, pubkey in watched.items()}

        expected = {
            "nested": (ata_rent,
                       modeled(nested_mint, owner_ata,
                               spec["nested_amount"])),
            "destination": destination_state,
            "owner_ata": (ata_rent,
                          modeled(owner_mint, wallet.pubkey,
                                  RECOVER_OWNER_AMOUNT)),
            "wallet": (1_000_000, b""),
        }
        start = snapshot()
        for role in ("owner_mint", "nested_mint"):
            expected[role] = start[role]
        pre_state_match = start == expected
        destination_amount = spec["destination_amount"]
        destination_lamports_before = destination_state[0]
        nested_lamports_before = ata_rent
        for step in spec["steps"]:
            before = snapshot()
            if step["action"] == "create_destination":
                instruction = create_ata_instruction(
                    destination, wallet.pubkey, nested_mint)
                signers = [payer]
            else:
                instruction = recover_nested_instruction(
                    nested, nested_mint, destination,
                    owner_ata, owner_mint, wallet.pubkey,
                    token_program_id)
                signers = [payer, wallet]
            sig, status = _send(url, payer, signers,
                                [instruction])
            err = status.get("err")
            after = snapshot()
            if err is None and \
                    step["action"] == "create_destination":
                expected["destination"] = (
                    max(before["destination"][0], ata_rent),
                    modeled(nested_mint, wallet.pubkey,
                            destination_amount))
            elif err is None:
                destination_amount += spec["nested_amount"]
                expected["nested"] = (0, None)
                expected["destination"] = (
                    before["destination"][0],
                    modeled(nested_mint, wallet.pubkey,
                            destination_amount))
                expected["wallet"] = (
                    before["wallet"][0]
                    + nested_lamports_before, b"")
            evidence = _tx_evidence(url, sig)
            rows.append({
                "scenario": name,
                "label": step["label"],
                "action": step["action"],
                "expect_ok": step["expect_ok"],
                "expect_reason": step["reason"],
                "expected_error_kind": step["error_kind"],
                "expected_inner_instructions":
                    step["inner_instructions"],
                "sig": sig,
                "err": err,
                "error_kind": instruction_error_kind(err),
                "actual_ok": err is None,
                "unchanged": after == before,
                "state_match": after == expected,
                "inner_instruction_count":
                    evidence["inner_instruction_count"],
                "cpi_max_depth": evidence["cpi"]["max_depth"],
                "cpi_inner_program_ids":
                    evidence["cpi"]["inner_program_ids"],
                "evidence": evidence,
            })
        final = snapshot()
        summaries.append({
            "name": name,
            "wallet": wallet.address,
            "owner_ata": chain.b58encode(owner_ata),
            "nested_ata": chain.b58encode(nested),
            "destination_ata": chain.b58encode(destination),
            "nested_amount": spec["nested_amount"],
            "destination_mode": spec["destination_mode"],
            "destination_amount_before":
                spec["destination_amount"],
            "destination_amount_after": destination_amount,
            "destination_lamports_before":
                destination_lamports_before,
            "destination_lamports_after":
                final["destination"][0],
            "destination_bytes_match":
                final["destination"][1]
                == modeled(nested_mint, wallet.pubkey,
                           destination_amount),
            "destination_decoded": behavior.decode_account(
                final["destination"][1])
                if final["destination"][1] else None,
            "nested_closed": final["nested"] == (0, None),
            "nested_lamports_before": nested_lamports_before,
            "wallet_lamports_delta":
                final["wallet"][0] - start["wallet"][0],
            "owner_ata_unchanged":
                final["owner_ata"] == start["owner_ata"],
            "mints_unchanged":
                final["owner_mint"] == start["owner_mint"]
                and final["nested_mint"]
                == start["nested_mint"],
            "pre_state_match": pre_state_match,
            "final_state_match": final == expected,
        })
    leg = {
        "note": "pinned Associated Token and "
                + ("Token-2022" if is_2022 else "SPL Token")
                + " bytes preloaded at their canonical "
                "ids, as in the ATA legs; five scenarios "
                "on fresh wallets sharing two "
                "extension-free mints sample the "
                "destination starting state and a zero "
                "nested balance. RecoverNested does not "
                "create the destination: a nonexistent "
                "or lamport-funded-only destination "
                "refuses the recovery unchanged, zero "
                "nested balance included, and the same "
                "recovery succeeds once the caller "
                "creates the destination ATA. A "
                "zero-balance recovery still transfers "
                "zero and closes, leaving the "
                "destination balance exact and moving "
                "the nested rent to the wallet, which "
                "signs every recovery; the fee payer is "
                "a separate key. Extension mints in "
                "these shapes are not exercised; "
                "not an audit",
        "token_program_id": token_program_id,
        "account_data_len": account_len,
        "extension_tail_hex": expected_tail.hex(),
        "wallet_signed": True,
        "owner_mint": chain.b58encode(owner_mint),
        "nested_mint": chain.b58encode(nested_mint),
        "owner_amount": RECOVER_OWNER_AMOUNT,
        "nested_amount": RECOVER_NESTED_AMOUNT,
        "destination_funded_lamports":
            RECOVER_DESTINATION_FUNDED_LAMPORTS,
        "setup": setup,
        "pre_state_match": all(
            s["pre_state_match"] for s in summaries),
        "scenarios": summaries,
        "cases": rows,
    }
    leg["all_agree"] = bool(
        all(s["err"] is None for s in setup)
        and leg["pre_state_match"]
        and all(r["actual_ok"] == r["expect_ok"]
                and r["error_kind"]
                == r["expected_error_kind"]
                and r["state_match"]
                and (r["unchanged"] == (not r["expect_ok"]))
                and (r["expected_inner_instructions"] is None
                     or r["inner_instruction_count"]
                     == r["expected_inner_instructions"])
                for r in rows)
        and all(s["nested_closed"]
                and s["final_state_match"]
                and s["destination_bytes_match"]
                and s["destination_amount_after"]
                == s["destination_amount_before"]
                + s["nested_amount"]
                and s["wallet_lamports_delta"]
                == s["nested_lamports_before"] > 0
                and s["owner_ata_unchanged"]
                and s["mints_unchanged"]
                for s in summaries))
    return leg


# --- pinned real Address Lookup Table leg -------------------------
# Model of the lookup-table program's sampled surface. Table
# account layout, modeled byte for byte: a 56-byte meta
# (u32 discriminant 1, u64 deactivation slot, u64
# last-extended slot, u8 last-extended start index, u8
# authority tag, 32 authority bytes -- zeroed when frozen --
# and 2 padding bytes), then the addresses, 32 bytes each,
# in append order. Duplicates are appended verbatim: the
# program does not deduplicate, sampled below. The table
# address is the PDA of [authority, recent_slot] under the
# program. Slot-stamped fields take the executing
# transaction's slot, which the leg reads from
# getTransaction, so the model stays exact instead of
# range-checking a clock read. Refusals leave the modeled
# bytes untouched. Combined-invalid inputs (two faults at
# once) are not sampled, so the check order inside
# lookup_table_apply is only asserted one fault at a time.
LOOKUP_TABLE_META_LEN = 56
LOOKUP_TABLE_NEVER_DEACTIVATED = 2 ** 64 - 1
LOOKUP_TABLE_MAX_ADDRESSES = 256
# The deactivation cooldown is this many blocks: a table
# closes only once its deactivation slot has left the
# 512-entry SlotHashes sysvar. Slot-number distance alone
# does not close it (a slot jump that produces no blocks
# leaves the entry in place), so the legs read the sysvar
# and pass its slots to the model; the slot-difference
# fallback in lookup_table_apply, for callers that pass
# no sysvar read, assumes a block in every slot. The
# exact boundary block is not sampled.
LOOKUP_TABLE_CLOSE_COOLDOWN_SLOTS = 512
SLOT_HASHES_SYSVAR_ID = \
    "SysvarS1otHashes111111111111111111111111111"


def lookup_table_address(authority_pubkey, recent_slot):
    """Canonical table address: PDA of [authority,
    recent_slot as u64 LE] under the lookup-table program."""
    return find_program_address(
        [authority_pubkey, struct.pack("<Q", recent_slot)],
        chain.b58decode(LOOKUP_TABLE_PROGRAM_ID))


def lookup_table_absent_state():
    return {"exists": False, "authority": None, "addresses": (),
            "deactivation_slot": LOOKUP_TABLE_NEVER_DEACTIVATED,
            "last_extended_slot": 0,
            "last_extended_slot_start_index": 0}


def lookup_table_bytes(state):
    """Exact modeled table account bytes, or None when the
    model says no account exists. Pure."""
    if not state["exists"]:
        return None
    authority = state["authority"]
    return (struct.pack(
                "<IQQBB", 1, state["deactivation_slot"],
                state["last_extended_slot"],
                state["last_extended_slot_start_index"],
                1 if authority is not None else 0)
            + (authority if authority is not None else bytes(32))
            + bytes(2)
            + b"".join(state["addresses"]))


def lookup_table_decode(data):
    """Table account bytes -> fields. Pure; raises ValueError
    on a shape the model cannot produce."""
    if data is None or len(data) < LOOKUP_TABLE_META_LEN \
            or (len(data) - LOOKUP_TABLE_META_LEN) % 32:
        raise ValueError("not a lookup table account shape")
    disc, deactivation, last_extended = struct.unpack_from(
        "<IQQ", data, 0)
    if disc != 1:
        raise ValueError(f"lookup table discriminant {disc}")
    authority = data[22:54] if data[21] else None
    return {
        "deactivation_slot": deactivation,
        "last_extended_slot": last_extended,
        "last_extended_slot_start_index": data[20],
        "authority": chain.b58encode(authority)
                     if authority is not None else None,
        "addresses": [
            chain.b58encode(data[56 + 32 * i:56 + 32 * (i + 1)])
            for i in range((len(data) - 56) // 32)],
    }


def parse_slot_hashes(data):
    """SlotHashes sysvar bytes -> slot list, newest first.
    Pure. Layout: u64 count, then count entries of
    (u64 slot, 32-byte hash), in a fixed-size account
    padded past the live entries. Raises ValueError on
    a count the data cannot hold."""
    if data is None or len(data) < 8:
        raise ValueError("not a slot-hashes sysvar shape")
    count = struct.unpack_from("<Q", data, 0)[0]
    if count > LOOKUP_TABLE_CLOSE_COOLDOWN_SLOTS \
            or len(data) < 8 + 40 * count:
        raise ValueError(
            f"slot-hashes count {count} does not fit "
            f"length {len(data)}")
    return [struct.unpack_from("<Q", data, 8 + 40 * i)[0]
            for i in range(count)]


def lookup_table_recent_slot(slot_hashes, exclude=None):
    """A create's recent slot, taken from SlotHashes
    itself: its newest entry (or the next older one when
    exclude names the newest, so two tables under one
    authority derive different PDAs). Pure.

    Never the current slot: on Agave the sysvar holds the
    parent slot and earlier, so the current slot is absent
    from a pre-send read and enters the sysvar before the
    create executes -- the model, driven with that read,
    predicts a stale-slot refusal for a create the program
    accepts, and every later case desyncs (Agave CI run
    52161061797: cooldown create at execution slot 15 with
    recent slot 14, absent from the 14-entry pre-send read,
    accepted on chain). The newest entry is present in the
    read and stays present for 512 blocks, so membership
    cannot flip between the read and execution."""
    for slot in slot_hashes:
        if slot != exclude:
            return slot
    raise ValueError(
        "no slot-hashes entry available as a recent slot")


# v0 execution leg helpers (same program/layout as above).
ALT_PROGRAM_ID = LOOKUP_TABLE_PROGRAM_ID
ALT_META_LEN = LOOKUP_TABLE_META_LEN
_ALT_ACTIVE = LOOKUP_TABLE_NEVER_DEACTIVATED


def create_lookup_table_instruction(table_pubkey,
                                    authority_pubkey,
                                    payer_pubkey, recent_slot,
                                    bump):
    return (chain.b58decode(ALT_PROGRAM_ID),
            [(table_pubkey, False, True),
             (authority_pubkey, True, False),
             (payer_pubkey, True, True),
             (chain.b58decode(SYSTEM_PROGRAM), False, False)],
            struct.pack("<IQB", 0, recent_slot, bump))


def extend_lookup_table_instruction(table_pubkey,
                                    authority_pubkey,
                                    payer_pubkey, addresses):
    return (chain.b58decode(ALT_PROGRAM_ID),
            [(table_pubkey, False, True),
             (authority_pubkey, True, False),
             (payer_pubkey, True, True),
             (chain.b58decode(SYSTEM_PROGRAM), False, False)],
            struct.pack("<IQ", 2, len(addresses))
            + b"".join(addresses))


def freeze_lookup_table_instruction(table_pubkey,
                                    authority_pubkey):
    return (chain.b58decode(ALT_PROGRAM_ID),
            [(table_pubkey, False, True),
             (authority_pubkey, True, False)],
            struct.pack("<I", 1))


def parse_lookup_table(data):
    """Table account bytes -> metadata + addresses. Pure.
    Raises ValueError on a length the layout cannot produce,
    so a truncated or padded read fails instead of parsing
    as a shorter table."""
    if data is None or len(data) < ALT_META_LEN \
            or (len(data) - ALT_META_LEN) % 32:
        raise ValueError(
            f"lookup table data length "
            f"{None if data is None else len(data)} is not "
            f"{ALT_META_LEN} + 32*n")
    state_type, deactivation_slot, last_extended_slot = \
        struct.unpack_from("<IQQ", data, 0)
    authority = None
    if data[21]:
        authority = chain.b58encode(data[22:54])
    return {
        "state_type": state_type,
        "deactivation_slot": deactivation_slot,
        "active": deactivation_slot == _ALT_ACTIVE,
        "last_extended_slot": last_extended_slot,
        "last_extended_start_index": data[20],
        "authority": authority,
        "addresses": [
            chain.b58encode(data[ALT_META_LEN + 32 * i:
                                 ALT_META_LEN + 32 * (i + 1)])
            for i in range((len(data) - ALT_META_LEN) // 32)],
        "data_len": len(data),
    }


def lookup_table_apply(state, op, claimed_authority,
                       authority_is_signer, execution_slot,
                       addresses=(), recent_slot=None, bump=None,
                       table_address=None,
                       has_payer_accounts=True,
                       slot_hashes=None):
    """One modeled instruction against a table state. Pure.

    Returns {ok, error_kind, state, cpi_depth,
    inner_program_ids}: the state after the instruction
    (unchanged on refusal), and the CPI shape the logs must
    show -- a successful create/extend CPIs into the System
    program at depth 2 (account creation / rent top-up),
    everything else stays at depth 1. The create authority
    need not sign (the payer does); every other instruction
    requires the authority's signature. Error kinds are the
    program's, compared exactly by the leg. A wrong-bump
    create splits two ways, both modeled: if the seeds with
    the supplied bump hash on-curve, derivation itself
    fails with the program's custom error 1 (reported as
    "Custom" by instruction_error_kind); if they hash
    off-curve to some other address, the table-address
    mismatch is InvalidArgument. slot_hashes is the
    SlotHashes sysvar's slot list read before the
    transaction landed: a create whose recent slot is
    not in it (future or stale) and a close whose
    deactivation slot still is are both refused
    InvalidInstructionData / InvalidArgument. Without a
    sysvar read, create checks only the future side and
    close falls back to slot difference, which assumes a
    block in every slot."""
    def refused(kind):
        return {"ok": False, "error_kind": kind, "state": state,
                "cpi_depth": 1, "inner_program_ids": []}

    def accepted(new_state, cpi_depth=1):
        return {"ok": True, "error_kind": None,
                "state": new_state, "cpi_depth": cpi_depth,
                "inner_program_ids": [SYSTEM_PROGRAM]
                if cpi_depth == 2 else []}

    if op == "create":
        candidate = hashlib.sha256(
            claimed_authority
            + struct.pack("<Q", recent_slot)
            + bytes([bump])
            + chain.b58decode(LOOKUP_TABLE_PROGRAM_ID)
            + b"ProgramDerivedAddress").digest()
        if _is_on_curve(candidate):
            return refused("Custom")
        if candidate != table_address:
            return refused("InvalidArgument")
        if recent_slot > execution_slot:
            return refused("InvalidInstructionData")
        if slot_hashes is not None \
                and recent_slot not in slot_hashes:
            # Stale recent slot: the seed slot must still
            # be in SlotHashes. Sampled by re-creating a
            # closed table's PDA after its cooldown.
            return refused("InvalidInstructionData")
        if state["exists"]:
            # Re-create of a live table is a no-op success,
            # not a refusal and not a reset.
            return accepted(state)
        return accepted(
            {"exists": True, "authority": claimed_authority,
             "addresses": (),
             "deactivation_slot":
                 LOOKUP_TABLE_NEVER_DEACTIVATED,
             "last_extended_slot": 0,
             "last_extended_slot_start_index": 0},
            cpi_depth=2)
    if op == "close" and not state["exists"]:
        # A closed table's account is system-owned (or
        # purged); the program's owner check refuses it
        # before the authority checks. Sampled for close
        # only; other instructions on an absent table
        # are not sampled.
        return refused("InvalidAccountOwner")
    if not authority_is_signer:
        return refused("MissingRequiredSignature")
    if state["authority"] is None:
        # Frozen (or absent): immutable to every instruction.
        return refused("Immutable")
    if claimed_authority != state["authority"]:
        return refused("IncorrectAuthority")
    deactivated = state["deactivation_slot"] \
        != LOOKUP_TABLE_NEVER_DEACTIVATED
    if op == "extend":
        if len(state["addresses"]) \
                >= LOOKUP_TABLE_MAX_ADDRESSES:
            # At the cap every extend is refused
            # InvalidArgument, empty batch included: the
            # full-table check precedes the empty check.
            return refused("InvalidArgument")
        if not addresses:
            return refused("InvalidInstructionData")
        if deactivated:
            return refused("InvalidArgument")
        if len(state["addresses"]) + len(addresses) \
                > LOOKUP_TABLE_MAX_ADDRESSES:
            # A batch crossing the cap from below is
            # refused whole, InvalidInstructionData, not
            # truncated to fit.
            return refused("InvalidInstructionData")
        if not has_payer_accounts:
            # Sampled with the table at exact rent exemption,
            # so the extend needs the payer/system accounts
            # for the rent top-up. Omitting them with a
            # lamport surplus already in the table is not
            # sampled.
            return refused("NotEnoughAccountKeys")
        start = state["last_extended_slot_start_index"] \
            if execution_slot == state["last_extended_slot"] \
            else len(state["addresses"])
        return accepted(
            {**state,
             "addresses": state["addresses"] + tuple(addresses),
             "last_extended_slot": execution_slot,
             "last_extended_slot_start_index": start},
            cpi_depth=2)
    if op == "freeze":
        if deactivated:
            return refused("InvalidArgument")
        return accepted({**state, "authority": None})
    if op == "deactivate":
        if deactivated:
            return refused("InvalidArgument")
        return accepted({**state,
                         "deactivation_slot": execution_slot})
    if op == "close":
        if not deactivated:
            return refused("InvalidArgument")
        if slot_hashes is not None:
            if state["deactivation_slot"] in slot_hashes:
                return refused("InvalidArgument")
        elif execution_slot - state["deactivation_slot"] \
                <= LOOKUP_TABLE_CLOSE_COOLDOWN_SLOTS:
            return refused("InvalidArgument")
        return accepted(lookup_table_absent_state())
    raise ValueError(f"unknown lookup table op {op!r}")


def lookup_table_cases(payer_pubkey, mallory_pubkey,
                       recent_slot):
    """The 27 sampled instructions. Pure.

    Returns (rows, tables, addresses): tables maps a role to
    (address, bump, recent_slot); addresses holds the three
    deterministic throwaway addresses the extends append
    (table entries need not be live accounts). Each row is
    {name, instruction, table, data, accounts, signers,
    model}: accounts are (role, signer, writable) over
    payer/mallory/table roles/system, signers the roles that
    sign besides the fee payer, and model the kwargs
    lookup_table_apply is driven with at the executing
    transaction's slot. Expected outcomes come from the
    model, never hand-written per row. Table A is the
    payer's and ends deactivated; table B is mallory's,
    created without her signature, and ends frozen."""
    future_slot = recent_slot + 100_000
    tables = {}
    for role, authority, slot in (
            ("table_a", payer_pubkey, recent_slot),
            ("table_b", mallory_pubkey, recent_slot),
            ("table_future", payer_pubkey, future_slot)):
        address, bump = lookup_table_address(authority, slot)
        tables[role] = (address, bump, slot)
    addresses = {
        name: hashlib.sha256(
            f"meridian lookup table address {name}"
            .encode()).digest()
        for name in ("x", "y", "z")}
    x, y, z = (addresses[name] for name in ("x", "y", "z"))
    pubkeys = {"payer": payer_pubkey, "mallory": mallory_pubkey}

    def row(name, instruction, table, data, accounts, signers,
            **model):
        return {"name": name, "instruction": instruction,
                "table": table, "data": data,
                "accounts": accounts, "signers": signers,
                "model": model}

    def create_row(name, table, authority_role,
                   authority_signer=True, bump_delta=0):
        address, bump, slot = tables[table]
        bump = (bump + bump_delta) % 256
        return row(
            name, "CreateLookupTable", table,
            struct.pack("<IQB", 0, slot, bump),
            [(table, False, True),
             (authority_role, authority_signer, False),
             ("payer", True, True), ("system", False, False)],
            [authority_role] if authority_signer
            and authority_role != "payer" else [],
            op="create",
            claimed_authority=pubkeys[authority_role],
            authority_is_signer=authority_signer,
            recent_slot=slot, bump=bump, table_address=address)

    def extend_row(name, table, authority_role, new_addresses,
                   authority_signer=True,
                   has_payer_accounts=True):
        accounts = [(table, False, True),
                    (authority_role, authority_signer, False)]
        if has_payer_accounts:
            accounts += [("payer", True, True),
                         ("system", False, False)]
        return row(
            name, "ExtendLookupTable", table,
            struct.pack("<IQ", 2, len(new_addresses))
            + b"".join(new_addresses),
            accounts,
            [authority_role] if authority_signer
            and authority_role != "payer" else [],
            op="extend",
            claimed_authority=pubkeys[authority_role],
            authority_is_signer=authority_signer,
            addresses=tuple(new_addresses),
            has_payer_accounts=has_payer_accounts)

    def simple_row(name, instruction, variant, table,
                   authority_role, authority_signer=True,
                   recipient=False):
        accounts = [(table, False, True),
                    (authority_role, authority_signer, False)]
        if recipient:
            accounts.append(("payer", False, True))
        return row(
            name, instruction, table,
            struct.pack("<I", variant), accounts,
            [authority_role] if authority_signer
            and authority_role != "payer" else [],
            op=instruction.replace("LookupTable", "").lower(),
            claimed_authority=pubkeys[authority_role],
            authority_is_signer=authority_signer)

    rows = [
        create_row("create_wrong_bump", "table_a", "payer",
                   bump_delta=1),
        create_row("create", "table_a", "payer"),
        create_row("create_again", "table_a", "payer"),
        extend_row("extend_wrong_authority", "table_a",
                   "mallory", [x]),
        extend_row("extend_empty", "table_a", "payer", []),
        extend_row("extend_without_payer_accounts", "table_a",
                   "payer", [x], has_payer_accounts=False),
        extend_row("extend_xy", "table_a", "payer", [x, y]),
        extend_row("extend_duplicate_x", "table_a", "payer",
                   [x]),
        simple_row("close_before_deactivate",
                   "CloseLookupTable", 4, "table_a", "payer",
                   recipient=True),
        simple_row("close_wrong_authority",
                   "CloseLookupTable", 4, "table_a", "mallory",
                   recipient=True),
        simple_row("deactivate_wrong_authority",
                   "DeactivateLookupTable", 3, "table_a",
                   "mallory"),
        simple_row("deactivate", "DeactivateLookupTable", 3,
                   "table_a", "payer"),
        simple_row("deactivate_again",
                   "DeactivateLookupTable", 3, "table_a",
                   "payer"),
        extend_row("extend_after_deactivate", "table_a",
                   "payer", [z]),
        simple_row("freeze_after_deactivate",
                   "FreezeLookupTable", 1, "table_a", "payer"),
        simple_row("close_immediately_after_deactivate",
                   "CloseLookupTable", 4, "table_a", "payer",
                   recipient=True),
        create_row("create_future_slot", "table_future",
                   "payer"),
        create_row("create_b_unsigned_authority", "table_b",
                   "mallory", authority_signer=False),
        extend_row("extend_b_unsigned_authority", "table_b",
                   "mallory", [x], authority_signer=False),
        extend_row("extend_b_xy", "table_b", "mallory",
                   [x, y]),
        simple_row("freeze_b_wrong_authority",
                   "FreezeLookupTable", 1, "table_b", "payer"),
        simple_row("freeze_b_unsigned_authority",
                   "FreezeLookupTable", 1, "table_b", "mallory",
                   authority_signer=False),
        simple_row("freeze_b", "FreezeLookupTable", 1,
                   "table_b", "mallory"),
        simple_row("freeze_b_again", "FreezeLookupTable", 1,
                   "table_b", "mallory"),
        extend_row("extend_frozen_b", "table_b", "mallory",
                   [z]),
        simple_row("deactivate_frozen_b",
                   "DeactivateLookupTable", 3, "table_b",
                   "mallory"),
        simple_row("close_frozen_b", "CloseLookupTable", 4,
                   "table_b", "mallory", recipient=True),
    ]
    return rows, tables, addresses


def _read_account_full(url, pubkey):
    """(lamports, owner, data) at processed commitment, or
    (0, None, None) when absent/closed."""
    value = _rpc(url, "getAccountInfo", [
        chain.b58encode(pubkey),
        {"encoding": "base64", "commitment": "processed"}])["value"]
    if value is None or value["lamports"] == 0:
        return 0, None, None
    return (value["lamports"], value["owner"],
            base64.b64decode(value["data"][0]))


def _slot_hashes(url):
    """SlotHashes sysvar slots, newest first, at processed
    commitment."""
    value = _rpc(url, "getAccountInfo", [
        SLOT_HASHES_SYSVAR_ID,
        {"encoding": "base64",
         "commitment": "processed"}])["value"]
    if value is None:
        raise RuntimeError("slot-hashes sysvar not found")
    return parse_slot_hashes(
        base64.b64decode(value["data"][0]))


def slot_hashes_membership_pending(slot_hashes, slot):
    """True when slot is absent from a SlotHashes read
    only because it has not entered the sysvar yet (newer
    than its newest entry, or the sysvar is still empty),
    so membership will flip to present before a
    transaction sent now executes. A slot older than the
    newest entry and absent has aged out (or was skipped)
    and stays absent. Pure."""
    return slot not in slot_hashes and (
        not slot_hashes or slot > slot_hashes[0])


def _slot_hashes_stable_for_close(url, deactivation_slot,
                                  timeout=120):
    """SlotHashes read whose membership for
    deactivation_slot cannot flip before a close sent now
    executes, plus the polls waited. The mirror of the
    create recent-slot race: a table deactivated in the
    current slot is absent from a pre-send read on Agave
    (the sysvar holds the parent and earlier) and present
    at execution, so the model predicted an immediate
    close would succeed and the program refused it
    InvalidArgument (Agave CI run 52164896034:
    deactivation slot 16, absent from the pre-send read,
    close executed slot 18). Wait for the slot to enter
    the sysvar; once in, it stays for 512 blocks. An
    aged-out slot returns at once."""
    started = time.time()
    polls = 0
    hashes = _slot_hashes(url)
    while slot_hashes_membership_pending(
            hashes, deactivation_slot):
        if time.time() - started > timeout:
            raise RuntimeError(
                f"deactivation slot {deactivation_slot} "
                f"never entered slot hashes")
        time.sleep(0.25)
        polls += 1
        hashes = _slot_hashes(url)
    return hashes, polls


def _lookup_table_leg(url, payer):
    """Execute the preloaded pinned Address Lookup Table ELF
    through the 27-case model, exact table bytes, owner, and
    rent lamports read back after every case.

    Preload happens at validator start (see run()); this leg
    only sends transactions and reads state back. The payer
    is table A's authority and pays every fee and rent;
    mallory is table B's authority and the wrong-authority
    signer. Slot-stamped model fields use each
    transaction's slot from getTransaction."""
    alt_key = chain.b58decode(LOOKUP_TABLE_PROGRAM_ID)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    mallory = Keypair()
    sig, status = _send(url, payer, [payer], [(
        system_key,
        [(payer.pubkey, True, True),
         (mallory.pubkey, False, True)],
        struct.pack("<IQ", 2, 100_000_000))])
    setup = [{"step": "fund-mallory", "sig": sig,
              "err": status.get("err")}]
    # From SlotHashes, not getSlot: the current slot is
    # not in the sysvar yet on Agave and would enter it
    # between the model read and execution (see
    # lookup_table_recent_slot).
    recent_slot = lookup_table_recent_slot(_slot_hashes(url))
    rows, tables, addresses = lookup_table_cases(
        payer.pubkey, mallory.pubkey, recent_slot)
    roles = {"payer": payer.pubkey, "mallory": mallory.pubkey,
             "system": system_key}
    roles.update({role: address for role, (address, _b, _s)
                  in tables.items()})
    keypairs = {"payer": payer, "mallory": mallory}
    states = {role: lookup_table_absent_state()
              for role in tables}
    rent_by_len = {}

    def expected_lamports(model_bytes):
        if model_bytes is None:
            return 0
        if len(model_bytes) not in rent_by_len:
            rent_by_len[len(model_bytes)] = _rpc(
                url, "getMinimumBalanceForRentExemption",
                [len(model_bytes)])
        return rent_by_len[len(model_bytes)]

    case_rows = []
    for case in rows:
        resolved = [(roles[role], signer, writable)
                    for role, signer, writable
                    in case["accounts"]]
        signers = [payer] + [keypairs[role]
                             for role in case["signers"]]
        slot_before = _rpc(url, "getSlot",
                           [{"commitment": "processed"}])
        # Create/close outcomes turn on SlotHashes
        # membership; read it before the transaction
        # lands, with membership that cannot flip in the
        # slot or two before execution: the create recent
        # slot is the sysvar's newest entry at selection
        # (512 blocks from expiry, and already present --
        # a current-slot recent slot would flip from
        # absent to present), the future slot stays
        # future, and a close of a deactivated table waits
        # for its deactivation slot to enter the sysvar
        # if it has not yet (the same flip, mirrored).
        slot_hashes = None
        slot_hashes_wait_polls = 0
        if case["model"]["op"] in ("create", "close"):
            state_before = states[case["table"]]
            if case["model"]["op"] == "close" \
                    and state_before["exists"] \
                    and state_before["deactivation_slot"] \
                        != LOOKUP_TABLE_NEVER_DEACTIVATED:
                slot_hashes, slot_hashes_wait_polls = \
                    _slot_hashes_stable_for_close(
                        url,
                        state_before["deactivation_slot"])
            else:
                slot_hashes = _slot_hashes(url)
        sig, status = _send(url, payer, signers,
                            [(alt_key, resolved,
                              case["data"])])
        err = status.get("err")
        evidence = _tx_evidence(url, sig)
        execution_slot = evidence["slot"] \
            if evidence["available"] else slot_before
        model = lookup_table_apply(
            states[case["table"]],
            execution_slot=execution_slot,
            slot_hashes=slot_hashes, **case["model"])
        states[case["table"]] = model["state"]
        model_bytes = lookup_table_bytes(model["state"])
        lamports, owner, actual = _read_account_full(
            url, roles[case["table"]])
        state_match = actual == model_bytes
        lamports_match = lamports \
            == expected_lamports(model_bytes)
        owner_match = owner == (
            LOOKUP_TABLE_PROGRAM_ID
            if model_bytes is not None else None)
        cpi = evidence["cpi"]
        cpi_match = cpi["max_depth"] == model["cpi_depth"] \
            and cpi["inner_program_ids"] \
            == model["inner_program_ids"]
        case_rows.append({
            "name": case["name"],
            "instruction": case["instruction"],
            "table": case["table"],
            "expect_ok": model["ok"],
            "expect_error_kind": model["error_kind"],
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "execution_slot": execution_slot,
            "state_match": state_match,
            "lamports_match": lamports_match,
            "owner_match": owner_match,
            "cpi_match": cpi_match,
            "slot_hashes_wait_polls":
                slot_hashes_wait_polls,
            "model_sha256": None if model_bytes is None
                            else hashlib.sha256(
                                model_bytes).hexdigest(),
            "actual_sha256": None if actual is None
                             else hashlib.sha256(
                                 actual).hexdigest(),
            "account_data_len": None if actual is None
                                else len(actual),
            "account_lamports": lamports,
            "expected_lamports":
                expected_lamports(model_bytes),
            "agree": (err is None) == model["ok"]
                     and instruction_error_kind(err)
                     == model["error_kind"]
                     and state_match and lamports_match
                     and owner_match and cpi_match
                     and evidence["available"]
                     and (evidence["compute_units"] or 0) > 0,
            "evidence": evidence,
        })
    finals = {}
    for role in ("table_a", "table_b"):
        lamports, owner, data = _read_account_full(
            url, roles[role])
        address, bump, slot = tables[role]
        finals[role] = {
            "address": chain.b58encode(address),
            "bump": bump,
            "recent_slot": slot,
            "owner": owner,
            "lamports": lamports,
            "decoded": lookup_table_decode(data)
                       if data is not None else None,
        }
    leg = _preloaded_readback(
        url, LOOKUP_TABLE_PROGRAM_ID, LOOKUP_TABLE_FIXTURE,
        LOOKUP_TABLE_ELF_SHA256,
        "local validator pinned Address Lookup Table "
        "(preload)")
    leg.update({
        "note": "preloaded into genesis state at the "
                "canonical id, not deployed through the "
                "upgradeable loader: the ELF is sBPF v0 and "
                "the current upgradeable loader refuses "
                "pre-v3 deploys. On mainnet the program "
                "sits under the upgradeable loader with no "
                "upgrade authority (receipt address-lookup-"
                "table-2026-12-26), so the local authority "
                "read agrees on none while the loader "
                "wrapping is the preload's, not mainnet's. "
                "Sampled: create/extend/freeze/deactivate "
                "and the refusal shapes in the case list, "
                "duplicate addresses appended verbatim, "
                "re-create as a no-op, create without the "
                "authority's signature. Not exercised "
                "here: close after the deactivation "
                "cooldown and the 256-address cap (the "
                "close/cap leg), extend without payer "
                "accounts when the table already holds a "
                "lamport surplus, combined-invalid inputs, "
                "and v0 transactions resolving accounts "
                "through a table; not an audit",
        "recent_slot": recent_slot,
        "setup": setup,
        "addresses": {name: chain.b58encode(pubkey)
                      for name, pubkey in addresses.items()},
        "cases": case_rows,
        "table_a": finals["table_a"],
        "table_b": finals["table_b"],
        "all_agree": all(s["err"] is None for s in setup)
                     and all(r["agree"] for r in case_rows),
    })
    return leg


# --- pinned Address Lookup Table close/cap leg --------------------
# Two tables against the same pinned ELF. The cooldown
# table is created, extended, and deactivated at the
# start of the run (see run()), so in a full run the
# other legs produce the 512 blocks its close cooldown
# needs and the wait in this leg is zero; a filtered run
# waits for the remainder. The cap table is extended to
# exactly 256 addresses. Rows are pure builders like
# lookup_table_cases; expected outcomes come from
# lookup_table_apply driven with the SlotHashes read
# before each create/close lands.


def _alt_row(name, instruction, table, data, accounts,
             signers, **model):
    return {"name": name, "instruction": instruction,
            "table": table, "data": data,
            "accounts": accounts, "signers": signers,
            "model": model}


def lookup_table_cooldown_setup_cases(payer_pubkey,
                                      recent_slot):
    """The 4 setup instructions. Pure. The payer is the
    cooldown table's authority; the recipient is a fresh
    account the close later lands the rent in."""
    address, bump = lookup_table_address(
        payer_pubkey, recent_slot)
    addresses = tuple(
        hashlib.sha256(
            f"meridian lookup table cooldown address {i}"
            .encode()).digest()
        for i in range(3))
    rows = [
        _alt_row(
            "create_cooldown_table", "CreateLookupTable",
            "table_cooldown",
            struct.pack("<IQB", 0, recent_slot, bump),
            [("table_cooldown", False, True),
             ("payer", True, False),
             ("payer", True, True),
             ("system", False, False)], [],
            op="create", claimed_authority=payer_pubkey,
            authority_is_signer=True,
            recent_slot=recent_slot, bump=bump,
            table_address=address),
        _alt_row(
            "extend_cooldown_table", "ExtendLookupTable",
            "table_cooldown",
            struct.pack("<IQ", 2, len(addresses))
            + b"".join(addresses),
            [("table_cooldown", False, True),
             ("payer", True, False),
             ("payer", True, True),
             ("system", False, False)], [],
            op="extend", claimed_authority=payer_pubkey,
            authority_is_signer=True, addresses=addresses),
        _alt_row(
            "deactivate_cooldown_table",
            "DeactivateLookupTable", "table_cooldown",
            struct.pack("<I", 3),
            [("table_cooldown", False, True),
             ("payer", True, False)], [],
            op="deactivate",
            claimed_authority=payer_pubkey,
            authority_is_signer=True),
        _alt_row(
            "close_cooldown_immediately",
            "CloseLookupTable", "table_cooldown",
            struct.pack("<I", 4),
            [("table_cooldown", False, True),
             ("payer", True, False),
             ("recipient", False, True)], [],
            op="close", claimed_authority=payer_pubkey,
            authority_is_signer=True),
    ]
    return rows, (address, bump, recent_slot), addresses


def lookup_table_close_cap_cases(payer_pubkey,
                                 mallory_pubkey,
                                 cooldown_recent_slot,
                                 cap_recent_slot):
    """The 18 cap/close instructions. Pure.

    Both tables name the payer as authority, so their
    recent slots must differ or the PDAs collide; the
    leg ensures that. Batches of 30 are the largest
    extend a 1232-byte transaction carries with these
    accounts; 31 exceeds
    it before the program runs. Returns (rows, tables,
    cap_addresses): tables maps role to (address, bump,
    recent_slot); cap_addresses holds 257 deterministic
    addresses, the first 256 ending in the table and the
    257th used only by the refused crossing/past-cap
    batches."""
    if cooldown_recent_slot == cap_recent_slot:
        raise ValueError(
            "cooldown and cap recent slots must differ: "
            "same authority and slot derive the same PDA")
    tables = {}
    for role, authority, slot in (
            ("table_cooldown", payer_pubkey,
             cooldown_recent_slot),
            ("table_cap", payer_pubkey, cap_recent_slot)):
        address, bump = lookup_table_address(authority, slot)
        tables[role] = (address, bump, slot)
    cap_addresses = tuple(
        hashlib.sha256(
            f"meridian lookup table cap address {i}"
            .encode()).digest()
        for i in range(LOOKUP_TABLE_MAX_ADDRESSES + 1))
    cap_address, cap_bump, _slot = tables["table_cap"]
    cooldown_address, cooldown_bump, _slot = \
        tables["table_cooldown"]

    def extend_row(name, new_addresses):
        return _alt_row(
            name, "ExtendLookupTable", "table_cap",
            struct.pack("<IQ", 2, len(new_addresses))
            + b"".join(new_addresses),
            [("table_cap", False, True),
             ("payer", True, False),
             ("payer", True, True),
             ("system", False, False)], [],
            op="extend", claimed_authority=payer_pubkey,
            authority_is_signer=True,
            addresses=tuple(new_addresses))

    def close_row(name, authority_role, authority_pubkey):
        return _alt_row(
            name, "CloseLookupTable", "table_cooldown",
            struct.pack("<I", 4),
            [("table_cooldown", False, True),
             (authority_role, True, False),
             ("recipient", False, True)],
            [authority_role]
            if authority_role != "payer" else [],
            op="close",
            claimed_authority=authority_pubkey,
            authority_is_signer=True)

    rows = [_alt_row(
        "create_cap_table", "CreateLookupTable",
        "table_cap",
        struct.pack("<IQB", 0, cap_recent_slot, cap_bump),
        [("table_cap", False, True),
         ("payer", True, False),
         ("payer", True, True),
         ("system", False, False)], [],
        op="create", claimed_authority=payer_pubkey,
        authority_is_signer=True,
        recent_slot=cap_recent_slot, bump=cap_bump,
        table_address=cap_address)]
    filled = 0
    for batch in [30] * 8 + [15]:
        rows.append(extend_row(
            f"extend_cap_to_{filled + batch}",
            cap_addresses[filled:filled + batch]))
        filled += batch
    rows += [
        extend_row("extend_cap_crossing_255_plus_2",
                   cap_addresses[255:257]),
        extend_row("extend_cap_to_256",
                   cap_addresses[255:256]),
        extend_row("extend_cap_past_256",
                   cap_addresses[256:257]),
        extend_row("extend_cap_empty_at_256", []),
        close_row("close_cooldown_wrong_authority",
                  "mallory", mallory_pubkey),
        close_row("close_cooldown_after_cooldown",
                  "payer", payer_pubkey),
        close_row("close_cooldown_again_absent",
                  "payer", payer_pubkey),
        _alt_row(
            "recreate_cooldown_table_stale_recent_slot",
            "CreateLookupTable", "table_cooldown",
            struct.pack("<IQB", 0, cooldown_recent_slot,
                        cooldown_bump),
            [("table_cooldown", False, True),
             ("payer", True, False),
             ("payer", True, True),
             ("system", False, False)], [],
            op="create", claimed_authority=payer_pubkey,
            authority_is_signer=True,
            recent_slot=cooldown_recent_slot,
            bump=cooldown_bump,
            table_address=cooldown_address),
    ]
    return rows, tables, cap_addresses


def _run_alt_close_cap_rows(url, payer, keypairs, roles,
                            states, rows, rent_by_len):
    """Execute close/cap rows against the pinned ELF,
    exact modeled bytes/owner/rent read back after every
    case, like _lookup_table_leg. Mutates states."""
    alt_key = chain.b58decode(LOOKUP_TABLE_PROGRAM_ID)

    def expected_lamports(model_bytes):
        if model_bytes is None:
            return 0
        if len(model_bytes) not in rent_by_len:
            rent_by_len[len(model_bytes)] = _rpc(
                url, "getMinimumBalanceForRentExemption",
                [len(model_bytes)])
        return rent_by_len[len(model_bytes)]

    case_rows = []
    for case in rows:
        resolved = [(roles[role], signer, writable)
                    for role, signer, writable
                    in case["accounts"]]
        signers = [payer] + [keypairs[role]
                             for role in case["signers"]]
        slot_before = _rpc(url, "getSlot",
                           [{"commitment": "processed"}])
        # Membership in the model read must not flip
        # before execution. Creates take their recent
        # slot from the sysvar (already present); a close
        # of a deactivated table waits for the
        # deactivation slot to enter the sysvar if it is
        # still the current slot -- absent from the read,
        # present at execution, the model would predict
        # the immediate close succeeds (see
        # _slot_hashes_stable_for_close).
        slot_hashes = None
        slot_hashes_wait_polls = 0
        if case["model"]["op"] in ("create", "close"):
            state_before = states[case["table"]]
            if case["model"]["op"] == "close" \
                    and state_before["exists"] \
                    and state_before["deactivation_slot"] \
                        != LOOKUP_TABLE_NEVER_DEACTIVATED:
                slot_hashes, slot_hashes_wait_polls = \
                    _slot_hashes_stable_for_close(
                        url,
                        state_before["deactivation_slot"])
            else:
                slot_hashes = _slot_hashes(url)
        recipient_before = _read_account_full(
            url, roles["recipient"])[0]
        sig, status = _send(url, payer, signers,
                            [(alt_key, resolved,
                              case["data"])])
        err = status.get("err")
        evidence = _tx_evidence(url, sig)
        execution_slot = evidence["slot"] \
            if evidence["available"] else slot_before
        state_before = states[case["table"]]
        model = lookup_table_apply(
            state_before, execution_slot=execution_slot,
            slot_hashes=slot_hashes, **case["model"])
        states[case["table"]] = model["state"]
        model_bytes = lookup_table_bytes(model["state"])
        lamports, owner, actual = _read_account_full(
            url, roles[case["table"]])
        recipient_after = _read_account_full(
            url, roles["recipient"])[0]
        state_match = actual == model_bytes
        lamports_match = lamports \
            == expected_lamports(model_bytes)
        owner_match = owner == (
            LOOKUP_TABLE_PROGRAM_ID
            if model_bytes is not None else None)
        cpi = evidence["cpi"]
        cpi_match = cpi["max_depth"] == model["cpi_depth"] \
            and cpi["inner_program_ids"] \
            == model["inner_program_ids"]
        case_rows.append({
            "name": case["name"],
            "instruction": case["instruction"],
            "table": case["table"],
            "expect_ok": model["ok"],
            "expect_error_kind": model["error_kind"],
            "sig": sig,
            "err": err,
            "error_kind": instruction_error_kind(err),
            "actual_ok": err is None,
            "execution_slot": execution_slot,
            "state_match": state_match,
            "lamports_match": lamports_match,
            "owner_match": owner_match,
            "cpi_match": cpi_match,
            "slot_hashes_count": None
                if slot_hashes is None
                else len(slot_hashes),
            "slot_hashes_wait_polls":
                slot_hashes_wait_polls,
            "recent_slot_in_slot_hashes": (
                case["model"]["recent_slot"] in slot_hashes
                if slot_hashes is not None
                and case["model"]["op"] == "create"
                else None),
            "deactivation_in_slot_hashes": (
                state_before["deactivation_slot"]
                in slot_hashes
                if slot_hashes is not None
                and case["model"]["op"] == "close"
                and state_before["exists"]
                and state_before["deactivation_slot"]
                != LOOKUP_TABLE_NEVER_DEACTIVATED
                else None),
            "recipient_lamports_before": recipient_before,
            "recipient_lamports_after": recipient_after,
            "model_sha256": None if model_bytes is None
                            else hashlib.sha256(
                                model_bytes).hexdigest(),
            "actual_sha256": None if actual is None
                             else hashlib.sha256(
                                 actual).hexdigest(),
            "account_data_len": None if actual is None
                                else len(actual),
            "account_lamports": lamports,
            "expected_lamports":
                expected_lamports(model_bytes),
            "agree": (err is None) == model["ok"]
                     and instruction_error_kind(err)
                     == model["error_kind"]
                     and state_match and lamports_match
                     and owner_match and cpi_match
                     and evidence["available"]
                     and (evidence["compute_units"] or 0) > 0,
            "evidence": evidence,
        })
    return case_rows


def _lookup_table_cooldown_setup(url, payer):
    """Create/extend/deactivate the cooldown table and
    refuse an immediate close. run() calls this at the
    start of the run, before the other legs, so their
    blocks elapse the close cooldown; the close/cap leg
    finishes it. Internal dict: carries keypairs, not
    JSON-able."""
    mallory, recipient = Keypair(), Keypair()
    # From SlotHashes, not getSlot: this create is the
    # first transaction after selection, so a current-slot
    # recent slot flips from absent in the model read to
    # present at execution on Agave and desyncs the whole
    # leg (see lookup_table_recent_slot).
    recent_slot = lookup_table_recent_slot(_slot_hashes(url))
    rows, table, addresses = \
        lookup_table_cooldown_setup_cases(
            payer.pubkey, recent_slot)
    roles = {"payer": payer.pubkey,
             "mallory": mallory.pubkey,
             "recipient": recipient.pubkey,
             "system": chain.b58decode(SYSTEM_PROGRAM),
             "table_cooldown": table[0]}
    states = {"table_cooldown":
              lookup_table_absent_state()}
    rent_by_len = {}
    cases = _run_alt_close_cap_rows(
        url, payer,
        {"payer": payer, "mallory": mallory}, roles,
        states, rows, rent_by_len)
    return {
        "mallory": mallory, "recipient": recipient,
        "recent_slot": recent_slot, "table": table,
        "addresses": addresses, "roles": roles,
        "states": states, "rent_by_len": rent_by_len,
        "cases": cases,
        "deactivation_slot":
            states["table_cooldown"]["deactivation_slot"],
    }


def _wait_deactivation_cooldown(url, deactivation_slot,
                                timeout=600):
    """Wait until deactivation_slot leaves SlotHashes.
    Returns the wait evidence; raises RuntimeError on
    timeout instead of letting the close case read as a
    model disagreement."""
    started = time.time()
    slot_before = _rpc(url, "getSlot",
                       [{"commitment": "processed"}])
    hashes = _slot_hashes(url)
    in_before = deactivation_slot in hashes
    polls = 0
    while deactivation_slot in hashes:
        if time.time() - started > timeout:
            raise RuntimeError(
                f"deactivation slot {deactivation_slot} "
                f"still in slot hashes after {timeout}s")
        time.sleep(1)
        polls += 1
        hashes = _slot_hashes(url)
    return {
        "waited_seconds": round(time.time() - started, 3),
        "polls": polls,
        "slot_before_wait": slot_before,
        "slot_after_wait": _rpc(
            url, "getSlot", [{"commitment": "processed"}]),
        "deactivation_in_slot_hashes_before_wait":
            in_before,
        "deactivation_in_slot_hashes_after_wait": False,
        "slot_hashes_count_after_wait": len(hashes),
    }


def _lookup_table_close_cap_leg(url, payer, setup=None,
                                setup_at_run_start=False):
    """256-address cap plus close after the deactivation
    cooldown, against the preloaded pinned ELF.

    setup is the cooldown table deactivated earlier
    (run() starts it before the other legs so a full run
    waits only for any remainder here); without one the
    setup runs
    now and this leg waits out the cooldown itself,
    after the cap cases. Either way the close waits for
    the deactivation slot to leave SlotHashes, on both
    backends: no time-travel cheatcode, because jumping
    the slot without producing blocks does not satisfy
    the program."""
    if setup is None:
        setup = _lookup_table_cooldown_setup(url, payer)
    mallory = setup["mallory"]
    # Newest SlotHashes entry, like the cooldown table's
    # (a current-slot recent slot flips membership before
    # execution on Agave), excluding the cooldown recent
    # slot: same authority and recent slot would derive
    # the same PDA, and in a filtered run the sysvar's
    # newest entry can still be the cooldown table's.
    cap_recent_slot = lookup_table_recent_slot(
        _slot_hashes(url), exclude=setup["recent_slot"])
    rows, tables, cap_addresses = \
        lookup_table_close_cap_cases(
            payer.pubkey, mallory.pubkey,
            setup["recent_slot"], cap_recent_slot)
    roles = dict(setup["roles"])
    roles["table_cap"] = tables["table_cap"][0]
    states = setup["states"]
    states["table_cap"] = lookup_table_absent_state()
    keypairs = {"payer": payer, "mallory": mallory}
    cap_rows, close_rows = rows[:14], rows[14:]
    case_rows = list(setup["cases"])
    case_rows += _run_alt_close_cap_rows(
        url, payer, keypairs, roles, states, cap_rows,
        setup["rent_by_len"])
    wait = _wait_deactivation_cooldown(
        url, setup["deactivation_slot"])
    table_lamports_before_close = _read_account_full(
        url, roles["table_cooldown"])[0]
    recipient_before_close = _read_account_full(
        url, roles["recipient"])[0]
    case_rows += _run_alt_close_cap_rows(
        url, payer, keypairs, roles, states, close_rows,
        setup["rent_by_len"])
    recipient_after_close = _read_account_full(
        url, roles["recipient"])[0]
    finals = {}
    for role in ("table_cap", "table_cooldown"):
        lamports, owner, data = _read_account_full(
            url, roles[role])
        address, bump, slot = tables[role]
        finals[role] = {
            "address": chain.b58encode(address),
            "bump": bump,
            "recent_slot": slot,
            "owner": owner,
            "lamports": lamports,
            "data_len": None if data is None else len(data),
            "decoded": lookup_table_decode(data)
                       if data is not None else None,
        }
    leg = _preloaded_readback(
        url, LOOKUP_TABLE_PROGRAM_ID, LOOKUP_TABLE_FIXTURE,
        LOOKUP_TABLE_ELF_SHA256,
        "local validator pinned Address Lookup Table "
        "(preload)")
    leg.update({
        "note": "same preloaded pinned bytes and loader "
                "limits as the 27-case lookup-table leg. "
                "Sampled: extend batches of 30 to 255, a "
                "crossing batch refused whole "
                "InvalidInstructionData, exactly 256, "
                "past-cap and empty-at-cap extends "
                "refused InvalidArgument; a table "
                "deactivated at run start (full run) or "
                "at leg start (filtered run) closed "
                "once its deactivation slot left the "
                "512-entry SlotHashes sysvar, rent "
                "landing in a fresh recipient, second "
                "close InvalidAccountOwner, stale-recent-"
                "slot re-create InvalidInstructionData. "
                "Create recent slots are the sysvar's "
                "newest entry at selection, never the "
                "current slot, which is absent from a "
                "pre-send sysvar read on Agave and enters "
                "it before execution; the immediate close "
                "likewise waits for its deactivation slot "
                "to enter the sysvar before sending. "
                "The cooldown counts blocks in "
                "SlotHashes, not slot distance, and no "
                "time-travel shortcut is used on either "
                "backend. Not exercised: the exact "
                "cooldown boundary block, combined-"
                "invalid inputs, v0 resolution through "
                "a 256-address or deactivated table; "
                "not an audit",
        "setup_at_run_start": setup_at_run_start,
        "cooldown_recent_slot": setup["recent_slot"],
        "cap_recent_slot": cap_recent_slot,
        "deactivation_slot": setup["deactivation_slot"],
        "cooldown_wait": wait,
        "cooldown_addresses": [
            chain.b58encode(a) for a in setup["addresses"]],
        "cap_addresses_expected": [
            chain.b58encode(a)
            for a in cap_addresses[:256]],
        "recipient": chain.b58encode(roles["recipient"]),
        "table_lamports_before_close":
            table_lamports_before_close,
        "recipient_lamports_before_close":
            recipient_before_close,
        "recipient_lamports_after_close":
            recipient_after_close,
        "recipient_lamports_delta":
            recipient_after_close - recipient_before_close,
        "cases": case_rows,
        "cap_table": finals["table_cap"],
        "cooldown_table": finals["table_cooldown"],
        "all_agree": all(r["agree"] for r in case_rows)
                     and recipient_after_close
                     - recipient_before_close
                     == table_lamports_before_close > 0
                     and finals["table_cooldown"]["lamports"]
                     == 0
                     and finals["table_cooldown"]["decoded"]
                     is None,
    })
    return leg


def _v0_lookup_leg(url, payer):
    """Create, extend, and freeze a real lookup table, then
    execute the pinned SPL Token and Memo programs in one v0
    transaction whose token source/destination resolve as
    writable lookup entries and whose mint resolves as a
    readonly one.

    The token accounts are this leg's own (fresh mint, src
    funded by MintTo, empty dst), so the v0 transfer's exact
    before/after account bytes are predictable through
    behavior.encode_account. Refusals: extension signed by
    the wrong authority and extension after freeze land and
    error with the table bytes unchanged; a v0 transaction
    naming a lookup index past the end of the table is
    refused at send time and never lands, with the token
    bytes unchanged. Deactivation/close are not exercised
    (a deactivated table stays usable through its cooldown,
    so no same-run refusal could evidence them)."""
    token_key = chain.b58decode(behavior.TOKEN_PROGRAM_ID)
    memo_key = chain.b58decode(memo_bridge.MEMO_PROGRAM_ID)
    system_key = chain.b58decode(SYSTEM_PROGRAM)
    mallory = Keypair()
    mint_kp, src_kp, dst_kp = Keypair(), Keypair(), Keypair()
    decimals = behavior.DECIMALS
    minted, moved = 1_000_000, 250_000

    def account_bytes(amount):
        return behavior.encode_account({
            "initialized": True, "mint": mint_kp.pubkey,
            "owner": payer.pubkey, "amount": amount,
            "delegate": None, "state": 1, "is_native": None,
            "delegated_amount": 0, "close_authority": None})

    # Token setup over legacy transactions: create and
    # initialize the mint and both accounts, mint to src.
    setup = []
    for label, kp, space in (
            ("create-mint", mint_kp, behavior.MINT_LEN),
            ("create-src", src_kp, behavior.ACCOUNT_LEN),
            ("create-dst", dst_kp, behavior.ACCOUNT_LEN)):
        rent = _rpc(url, "getMinimumBalanceForRentExemption",
                    [space])
        sig, status = _send(url, payer, [payer, kp], [(
            system_key,
            [(payer.pubkey, True, True), (kp.pubkey, True, True)],
            struct.pack("<IQQ", 0, rent, space) + token_key)])
        setup.append({"step": label, "sig": sig,
                      "err": status.get("err")})
    for label, accounts, data in (
            ("initialize-mint",
             [(mint_kp.pubkey, False, True)],
             bytes([20, decimals]) + payer.pubkey
             + b"\x01" + payer.pubkey),
            ("initialize-src",
             [(src_kp.pubkey, False, True),
              (mint_kp.pubkey, False, False)],
             bytes([18]) + payer.pubkey),
            ("initialize-dst",
             [(dst_kp.pubkey, False, True),
              (mint_kp.pubkey, False, False)],
             bytes([18]) + payer.pubkey),
            ("mint-to-src",
             [(mint_kp.pubkey, False, True),
              (src_kp.pubkey, False, True),
              (payer.pubkey, True, False)],
             bytes([7]) + struct.pack("<Q", minted))):
        sig, status = _send(url, payer, [payer],
                            [(token_key, accounts, data)])
        setup.append({"step": label, "sig": sig,
                      "err": status.get("err")})
    _lamports, src_before = _read_account(url, src_kp.pubkey)
    _lamports, dst_before = _read_account(url, dst_kp.pubkey)

    # Table lifecycle. recent_slot must be in the slot-hash
    # history when the create lands. The current slot is
    # not in the sysvar yet on Agave (it holds the parent
    # and earlier), so take its newest entry instead; the
    # PDA is derived from it.
    recent_slot = lookup_table_recent_slot(_slot_hashes(url))
    table_pubkey, bump = lookup_table_address(
        payer.pubkey, recent_slot)
    table_address = chain.b58encode(table_pubkey)
    addresses = [src_kp.pubkey, dst_kp.pubkey, mint_kp.pubkey]
    steps = []

    def table_state():
        value = _rpc(url, "getAccountInfo", [table_address, {
            "encoding": "base64",
            "commitment": "processed"}])["value"]
        if value is None:
            return None, None, None
        data = base64.b64decode(value["data"][0])
        return value, data, parse_lookup_table(data)

    sig, status = _send(url, payer, [payer], [
        create_lookup_table_instruction(
            table_pubkey, payer.pubkey, payer.pubkey,
            recent_slot, bump)])
    value, created_data, created = table_state()
    steps.append({"step": "createLookupTable", "sig": sig,
                  "err": status.get("err"),
                  "evidence": _tx_evidence(url, sig)})
    # Wrong authority cannot extend, even with the real
    # payer paying: landed, refused, bytes unchanged.
    sig, status = _send(url, payer, [payer, mallory], [
        extend_lookup_table_instruction(
            table_pubkey, mallory.pubkey, payer.pubkey,
            addresses)])
    _value, after_wrong_authority, _parsed = table_state()
    steps.append({
        "step": "extendWrongAuthority", "sig": sig,
        "err": status.get("err"),
        "error_kind": instruction_error_kind(
            status.get("err")),
        "unchanged": after_wrong_authority == created_data,
        "evidence": _tx_evidence(url, sig)})
    sig, status = _send(url, payer, [payer], [
        extend_lookup_table_instruction(
            table_pubkey, payer.pubkey, payer.pubkey,
            addresses)])
    _value, _extended_data, extended = table_state()
    steps.append({"step": "extendLookupTable", "sig": sig,
                  "err": status.get("err"),
                  "evidence": _tx_evidence(url, sig)})
    # Addresses extended in a slot are usable from the next
    # slot on; wait until the processed slot passes the
    # extension slot before freezing and spending through
    # the table, so the v0 leg is not racing activation.
    activation_slot = None
    for _ in range(60):
        slot = _rpc(url, "getSlot",
                    [{"commitment": "processed"}])
        if extended and slot > extended["last_extended_slot"]:
            activation_slot = slot
            break
        time.sleep(0.5)
    sig, status = _send(url, payer, [payer], [
        freeze_lookup_table_instruction(
            table_pubkey, payer.pubkey)])
    _value, frozen_data, frozen = table_state()
    steps.append({"step": "freezeLookupTable", "sig": sig,
                  "err": status.get("err"),
                  "evidence": _tx_evidence(url, sig)})

    # The v0 transaction: TransferChecked on the pinned SPL
    # Token ELF with src/dst writable through the table and
    # the mint readonly through it, plus a Memo instruction
    # in the same transaction. Program ids and the payer
    # signer are static keys, as sanitization requires.
    lookups = [(table_pubkey,
                [(0, src_kp.pubkey), (1, dst_kp.pubkey)],
                [(2, mint_kp.pubkey)])]
    instructions = [
        (token_key,
         [(src_kp.pubkey, False, True),
          (mint_kp.pubkey, False, False),
          (dst_kp.pubkey, False, True),
          (payer.pubkey, True, False)],
         bytes([12]) + struct.pack("<Q", moved)
         + bytes([decimals])),
        (memo_key, [(payer.pubkey, True, False)],
         b"v0 lookup transfer"),
    ]
    sig, status = _send_v0(url, payer, [payer], instructions,
                           lookups)
    v0_evidence = _tx_evidence(url, sig)
    _lamports, src_after = _read_account(url, src_kp.pubkey)
    _lamports, dst_after = _read_account(url, dst_kp.pubkey)
    loaded = v0_evidence.get("loaded_addresses") or {}
    steps.append({"step": "v0TransferCheckedAndMemo",
                  "sig": sig, "err": status.get("err"),
                  "evidence": v0_evidence})

    # Frozen means frozen: extension now lands and errors,
    # table bytes unchanged.
    sig, status = _send(url, payer, [payer], [
        extend_lookup_table_instruction(
            table_pubkey, payer.pubkey, payer.pubkey,
            [mallory.pubkey])])
    _value, after_frozen_extend, _parsed = table_state()
    steps.append({
        "step": "extendAfterFreeze", "sig": sig,
        "err": status.get("err"),
        "error_kind": instruction_error_kind(
            status.get("err")),
        "unchanged": after_frozen_extend == frozen_data,
        "evidence": _tx_evidence(url, sig)})

    # An index past the end of the table never lands: the
    # send itself is refused, and the token bytes the
    # transaction would have moved are unchanged.
    oor_rejected = None
    try:
        _send_v0(url, payer, [payer], instructions,
                 [(table_pubkey,
                   [(0, src_kp.pubkey), (9, dst_kp.pubkey)],
                   [(2, mint_kp.pubkey)])])
    except RuntimeError as exc:
        oor_rejected = str(exc)
    _lamports, src_final = _read_account(url, src_kp.pubkey)
    _lamports, dst_final = _read_account(url, dst_kp.pubkey)
    _value, table_final_data, table_final = table_state()

    expected_addresses = [chain.b58encode(a) for a in addresses]
    return {
        "program_id": ALT_PROGRAM_ID,
        "note": "native runtime program at its canonical "
                "id, created/extended/frozen on the local "
                "validator; no ELF is preloaded or pinned "
                "for it. The v0 transaction executes the "
                "pinned SPL Token and Memo bytes with "
                "src/dst resolved writable and the mint "
                "readonly through the frozen table; program "
                "ids and the signer are static keys, as v0 "
                "sanitization requires. Deactivation and "
                "close are not exercised: a deactivated "
                "table stays usable through its cooldown, "
                "so a same-run refusal would not evidence "
                "them. One table, three addresses, one v0 "
                "shape; not an audit",
        "table_address": table_address,
        "table_bump": bump,
        "recent_slot": recent_slot,
        "activation_slot": activation_slot,
        "setup": setup,
        "steps": steps,
        "created": created,
        "extended": extended,
        "frozen": frozen,
        "final": table_final,
        "table_owner": (value or {}).get("owner"),
        "expected_addresses": expected_addresses,
        "mint": mint_kp.address,
        "src": src_kp.address,
        "dst": dst_kp.address,
        "minted": minted,
        "moved": moved,
        "src_amount_before": behavior.decode_account(
            src_before)["amount"] if src_before else None,
        "dst_amount_before": behavior.decode_account(
            dst_before)["amount"] if dst_before else None,
        "src_amount_after": behavior.decode_account(
            src_after)["amount"] if src_after else None,
        "dst_amount_after": behavior.decode_account(
            dst_after)["amount"] if dst_after else None,
        "token_bytes_match": (
            src_before == account_bytes(minted)
            and dst_before == account_bytes(0)
            and src_after == account_bytes(minted - moved)
            and dst_after == account_bytes(moved)),
        "v0_version": v0_evidence.get("version"),
        "loaded_addresses": loaded,
        "loaded_match": (
            loaded.get("writable")
            == [src_kp.address, dst_kp.address]
            and loaded.get("readonly") == [mint_kp.address]),
        "out_of_range_index": 9,
        "out_of_range_rejected": oor_rejected,
        "unchanged_after_out_of_range": (
            oor_rejected is not None
            and src_final == src_after
            and dst_final == dst_after
            and table_final_data == frozen_data),
        "all_agree": bool(
            all(s["err"] is None for s in setup)
            and [s["err"] is None for s in steps]
            == [True, False, True, True, True, False]
            and steps[1]["unchanged"]
            and steps[5]["unchanged"]
            and created is not None
            and created["state_type"] == 1
            and created["active"]
            and created["authority"] == payer.address
            and created["addresses"] == []
            and created["data_len"] == ALT_META_LEN
            and extended is not None
            and extended["addresses"] == expected_addresses
            and extended["authority"] == payer.address
            and extended["last_extended_start_index"] == 0
            and extended["data_len"]
            == ALT_META_LEN + 32 * len(addresses)
            and activation_slot is not None
            and frozen is not None
            and frozen["authority"] is None
            and frozen["active"]
            and frozen["addresses"] == expected_addresses
            and (value or {}).get("owner") == ALT_PROGRAM_ID
            and src_before == account_bytes(minted)
            and dst_before == account_bytes(0)
            and src_after == account_bytes(minted - moved)
            and dst_after == account_bytes(moved)
            and v0_evidence.get("version") == 0
            and loaded.get("writable")
            == [src_kp.address, dst_kp.address]
            and loaded.get("readonly") == [mint_kp.address]
            and oor_rejected is not None
            and src_final == src_after
            and dst_final == dst_after
            and table_final_data == frozen_data),
    }


def _tx_evidence(url, sig, tries=20):
    for _ in range(tries):
        try:
            result = _rpc(url, "getTransaction", [sig, {
                "encoding": "json", "commitment": "confirmed",
                "maxSupportedTransactionVersion": 0}])
        except (OSError, RuntimeError, ValueError):
            result = None
        if result:
            return parse_tx_evidence(result)
        time.sleep(0.5)
    return parse_tx_evidence(None)


def _account_state(url, address):
    """(lamports, data_len) at processed commitment (the
    transactions above are already confirmed processed;
    confirmed reads lag a fresh validator and would report
    pre-extend / pre-close state), or (0, 0) when the
    account is absent/closed."""
    value = _rpc(url, "getAccountInfo", [address, {
        "encoding": "base64", "commitment": "processed"}])["value"]
    if value is None:
        return 0, 0
    return value["lamports"], len(base64.b64decode(
        value["data"][0]))


def _read_program(url, program_id, predicate, tries=60):
    info = {"found": False}
    for _ in range(tries):
        info = chain.program_bytes(
            program_id, url, commitment="confirmed")
        if info.get("found") and predicate(info):
            return info
        time.sleep(1)
    return info


# --- toolchain + validator process ---------------------------------

def find_solana_bin():
    env = os.environ.get("MERIDIAN_SOLANA_BIN")
    candidates = [Path(env)] if env else []
    found = shutil.which("solana-test-validator")
    if found:
        candidates.append(Path(found).parent)
    candidates += [
        # Agave >= 3.1 hard-asserts io_uring on Linux and panics
        # where seccomp blocks it; 3.0.x runs in such VMs.
        Path.home() / "workspace" / "solana-home-3.0" / ".local"
        / "share" / "solana" / "install" / "active_release" / "bin",
        Path.home() / "workspace" / "solana-home" / ".local"
        / "share" / "solana" / "install" / "active_release" / "bin",
        Path.home() / ".local" / "share" / "solana" / "install"
        / "active_release" / "bin",
    ]
    for cand in candidates:
        if (cand / "solana-test-validator").exists() \
                and (cand / "solana").exists():
            return cand
    return None


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _rpc(url, method, params, timeout=30):
    return chain.rpc(method, params, url, timeout=timeout)


def _wait_health(url, proc, timeout=120):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(
                f"test-validator exited early rc={proc.returncode}")
        try:
            if _rpc(url, "getHealth", [], timeout=5) == "ok":
                return
        except (OSError, RuntimeError, ValueError):
            pass
        time.sleep(1)
    raise RuntimeError("test-validator did not become healthy")


def _confirm(url, sig, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = _rpc(url, "getSignatureStatuses",
                   [[sig], {"searchTransactionHistory": True}])
        status = out["value"][0]
        if status and status.get("confirmationStatus") in (
                "processed", "confirmed", "finalized"):
            return status
        time.sleep(0.5)
    raise RuntimeError(f"tx {sig} not confirmed in {timeout}s")


def _send(url, fee_payer, signers, instructions):
    blockhash = chain.b58decode(_rpc(
        url, "getLatestBlockhash",
        [{"commitment": "processed"}])["value"]["blockhash"])
    tx = build_transaction(fee_payer, signers, instructions,
                           blockhash)
    sig = _rpc(url, "sendTransaction",
               [base64.b64encode(tx).decode(),
                {"encoding": "base64", "skipPreflight": True,
                 "preflightCommitment": "processed"}])
    return sig, _confirm(url, sig)


def _send_v0(url, fee_payer, signers, instructions, lookups):
    """Send a v0 transaction; same confirmation path as
    _send. A lookup index the table does not contain is
    refused by the RPC send itself (RuntimeError from
    chain.rpc), before any signature exists to confirm."""
    blockhash = chain.b58decode(_rpc(
        url, "getLatestBlockhash",
        [{"commitment": "processed"}])["value"]["blockhash"])
    tx = build_v0_transaction(fee_payer, signers, instructions,
                              lookups, blockhash)
    sig = _rpc(url, "sendTransaction",
               [base64.b64encode(tx).decode(),
                {"encoding": "base64", "skipPreflight": True,
                 "preflightCommitment": "processed"}])
    return sig, _confirm(url, sig)


def find_surfpool():
    env = os.environ.get("MERIDIAN_SURFPOOL_BIN")
    candidates = [Path(env)] if env else []
    found = shutil.which("surfpool")
    if found:
        candidates.append(Path(found))
    candidates.append(Path.home() / "workspace" / "surfpool-home"
                      / ".local" / "bin" / "surfpool")
    for cand in candidates:
        if cand.exists():
            return cand
    return None


def _receipt_verdict(url, receipt, expected, tries=30):
    """Poll receipt.py verify at confirmed commitment.

    Confirmed reads can lag a just-landed upgrade or rotation
    by a slot or two; the verdict sequence is only meaningful
    once the read catches up, so poll for the expected verdict
    and return the last result either way.
    """
    result = None
    for _ in range(tries):
        result = receipt_mod.verify_receipt(
            receipt, url, commitment="confirmed")
        if result["verdict"] == expected:
            break
        time.sleep(1)
    return {
        "verdict": result["verdict"],
        "tie": result["tie"]["verdict"],
        "staleness": result["staleness"]["status"],
        "authority_changes": result.get("authority_changes"),
        "metadata_changes": result.get("metadata_changes"),
    }


def run(elf_path=None, cap=1_000_000, settle_to=400_000,
        keep_ledger=False, backend=None, legs=None):
    """Local run. Returns a JSON-able receipt leg dict.

    legs (or MERIDIAN_VALIDATOR_LEGS) selects which legs
    run; unset runs every leg, the full cumulative run
    that stays the ship gate in Agave CI. A filtered run
    boots the same validator and preloads the same
    pinned fixtures, then executes only the selected
    legs (plus ATA dependencies); legs_run in the result
    names what actually ran, and only those legs are
    gated. Filtered results are for local iteration and
    must not be quoted as the full run.

    Backend: "surfpool" (offline, LiteSVM-based local validator
    replacement; RPC txs processed in-process) or "agave"
    (solana-test-validator; needs UDP for TPU forwarding and, on
    Agave >= 3.1, io_uring -- both blocked in some VMs, which is
    why surfpool is the default when present)."""
    # Leg filter first: an unknown leg name errors
    # before any validator boots.
    selected = parse_leg_filter(legs)
    backend = backend or os.environ.get(
        "MERIDIAN_VALIDATOR_BACKEND") or (
            "surfpool" if find_surfpool() else "agave")
    solana_bin = find_solana_bin()
    surfpool = find_surfpool()
    if backend == "agave" and solana_bin is None:
        return {"level": "not-run",
                "reason": "solana-test-validator not found; set "
                          "MERIDIAN_SOLANA_BIN"}
    if backend == "surfpool" and surfpool is None:
        return {"level": "not-run",
                "reason": "surfpool not found; set "
                          "MERIDIAN_SURFPOOL_BIN"}
    elf_path = Path(elf_path) if elf_path \
        else compiled_program.CHECKED_IN_SO
    elf = elf_path.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    # e_flags low byte is the sBPF version. Current clusters
    # only accept v3 deploys, so fail loudly before deploying
    # anything else instead of reading a loader rejection as a
    # lifecycle result.
    sbpf_version = elf[0x30] if len(elf) > 0x30 else None
    if sbpf_version != 3:
        return {"level": "not-run",
                "reason": f"settlement ELF is sBPF v"
                          f"{sbpf_version}, not v3; current "
                          "clusters reject pre-v3 deploys"}
    # Every preloaded fixture must be the pinned deployed
    # bytes before anything preloads it; a mismatch is a hard
    # stop, not a leg that quietly executes other bytes.
    mismatches = fixture_pin_mismatches()
    if mismatches:
        return {"level": "fixture-pin-mismatch",
                "mismatches": mismatches,
                "reason": "a preloaded fixture sha256 does not "
                          "match its pinned deployed ELF hash; "
                          "refusing to preload it"}

    rpc_port, faucet_port, gossip_port = (_free_port() for _ in range(3))
    url = f"http://127.0.0.1:{rpc_port}"
    payer, program_kp, channel_kp = Keypair(), Keypair(), Keypair()
    provider = Keypair().pubkey

    with tempfile.TemporaryDirectory(prefix="meridian-validator-") \
            as tmp:
        tmp = Path(tmp)
        payer.write_file(tmp / "payer.json")
        program_kp.write_file(tmp / "program.json")
        # Genesis-fund the throwaway payer. The faucet airdrop path
        # fails in this VM (TransactionDataTooLarge from the RPC
        # faucet client), and genesis funding is deterministic.
        (tmp / "payer-account.json").write_text(json.dumps({
            "pubkey": payer.address,
            "account": {"lamports": 10_000_000_000,
                        "data": ["", "base64"],
                        "owner": SYSTEM_PROGRAM,
                        "executable": False, "rentEpoch": 0}}))
        log = open(tmp / "validator.log", "wb")
        if backend == "surfpool":
            cmd = [str(surfpool), "start", "--offline",
                   "--no-tui", "--no-deploy",
                   "--port", str(rpc_port),
                   "--ws-port", str(faucet_port),
                   "--airdrop", payer.address,
                   "--airdrop-amount", "10000000000"]
            env = dict(os.environ, NO_DNA="1")
        else:
            cmd = [str(solana_bin / "solana-test-validator"),
                   "--reset", "--ledger", str(tmp / "ledger"),
                   "--rpc-port", str(rpc_port),
                   "--faucet-port", str(faucet_port),
                   "--gossip-port", str(gossip_port),
                   "--account", payer.address,
                   str(tmp / "payer-account.json")]
            # Genesis preload of the pinned Memo, token,
            # Associated Token, and Address Lookup Table
            # bytes at their canonical ids,
            # upgrades disabled; the upgradeable loader
            # refuses these v0 ELFs.
            for _label, program_id, fixture, _pin in \
                    PRELOADED_PROGRAMS:
                cmd += ["--bpf-program", program_id, str(fixture)]
            cmd.append("--quiet")
            env = None
        proc = subprocess.Popen(cmd, stdout=log,
                                stderr=subprocess.STDOUT, env=env,
                                cwd=tmp)
        try:
            _wait_health(url, proc)
            if backend == "surfpool":
                # Same genesis-state preload as Agave's
                # --bpf-program, via Surfpool's cheatcode:
                # canonical ids, immutable-loader owner,
                # executable, exact pinned bytes. Labelled a
                # cheatcode wherever the result is reported.
                for _label, program_id, fixture, _pin in \
                        PRELOADED_PROGRAMS:
                    _rpc(url, "surfnet_setAccount", [
                        program_id, {
                            "lamports": 1_000_000_000,
                            "data": fixture.read_bytes().hex(),
                            "executable": True,
                            "owner": MEMO_LOADER,
                            "rentEpoch": 0}])
            # Confirmed commitment lags processed by ~30 slots on
            # a fresh test validator; a confirmed blockhash is not
            # in the queue yet and txs die BlockhashNotFound.
            # Warm up, then use processed throughout.
            if backend == "agave":
                deadline = time.time() + 120
                while time.time() < deadline:
                    if _rpc(url, "getSlot",
                            [{"commitment": "confirmed"}]) > 10:
                        break
                    time.sleep(1)
            version = _rpc(url, "getVersion", [])
            balance = _rpc(url, "getBalance",
                           [payer.address])["value"]
            if balance < 1_000_000_000:
                raise RuntimeError(
                    f"genesis payer balance too low: {balance}")

            # Deactivate the close/cap leg's cooldown
            # table now, before the other legs, so their
            # blocks elapse its 512-block close cooldown
            # and the leg itself waits only for any
            # remainder in a full run. A filtered run
            # selecting only
            # that leg waits for the remainder there.
            alt_cooldown_setup = None
            if "address_lookup_table_close_cap" in selected:
                alt_cooldown_setup = \
                    _lookup_table_cooldown_setup(url, payer)

            if "lifecycle" in selected:
                deploy_steps = deploy_program(
                    url, payer, program_kp, elf)
                if any(step["err"] is not None
                       for step in deploy_steps):
                    return {"level": "deploy-failed",
                            "steps": deploy_steps}
                program_id = program_kp.address
                program_bytes = program_kp.pubkey

                rent = _rpc(url, "getMinimumBalanceForRentExemption",
                            [compiled_program.CHANNEL_LEN])
                steps = []
                create = (struct.pack("<IQQ", 0, rent,
                                      compiled_program.CHANNEL_LEN)
                          + program_bytes)
                sig, status = _send(url, payer, [payer, channel_kp], [(
                    chain.b58decode(SYSTEM_PROGRAM),
                    [(payer.pubkey, True, True),
                     (channel_kp.pubkey, True, True)], create)])
                steps.append({"step": "createAccount", "sig": sig,
                              "err": status.get("err")})
                sig, status = _send(url, payer, [payer], [(
                    program_bytes,
                    [(payer.pubkey, True, True),
                     (provider, False, False),
                     (channel_kp.pubkey, False, True)],
                    b"\x00" + struct.pack("<Q", cap))])
                steps.append({"step": "open", "sig": sig,
                              "err": status.get("err")})
                sig, status = _send(url, payer, [payer], [(
                    program_bytes,
                    [(channel_kp.pubkey, False, True),
                     (provider, False, False)],
                    b"\x01" + struct.pack("<QQ", settle_to, 1))])
                steps.append({"step": "settle", "sig": sig,
                              "err": status.get("err")})
                sig, status = _send(url, payer, [payer], [(
                    program_bytes,
                    [(channel_kp.pubkey, False, True),
                     (provider, False, False)],
                    b"\x01" + struct.pack("<QQ", cap + 1, 2))])
                steps.append({"step": "settle-over-cap", "sig": sig,
                              "err": status.get("err")})

                acct = _rpc(url, "getAccountInfo",
                            [channel_kp.address,
                             {"encoding": "base64",
                              "commitment": "confirmed"}])["value"]
                channel = compiled_program.parse_channel(
                    base64.b64decode(acct["data"][0]))

                # Receipt read: deployed bytes + authority from RPC,
                # tied against the checked-in ELF hash.
                # Default RPC commitment is finalized, which lags a
                # fresh test validator by ~32 slots; the program
                # account reads not-found there. Read confirmed and
                # poll briefly.
                info = {"found": False}
                for _ in range(60):
                    info = chain.program_bytes(
                        program_id, url, commitment="confirmed")
                    if info.get("found"):
                        break
                    time.sleep(1)
                tie = chain.tie(program_id, elf_sha, url, fetched=info)
                slot = _rpc(url, "getSlot",
                            [{"commitment": "confirmed"}])
                # Real receipt verdicts, produced by receipt.py
                # itself against validator state at confirmed
                # commitment, not hand-compared hash/authority.
                # The receipt's rpc_url is this local validator;
                # it is a lifecycle artifact, never a mainnet
                # receipt.
                receipt1 = receipt_mod.build_receipt(
                    program_id, url, label="local validator "
                    "settlement (lifecycle)", commitment="confirmed")
                receipt_verdicts = [_receipt_verdict(
                    url, receipt1, "fresh")]

                # Lifecycle: upgrade to a variant ELF, execute the
                # upgraded bytes, rotate the upgrade authority, then
                # set it to none. Each transition is read back over
                # RPC; the first receipt's pins must mismatch after
                # the upgrade and after the rotation.
                variant = upgraded_variant(elf)
                variant_sha = hashlib.sha256(variant).hexdigest()
                buffer_kp, buffer_steps = write_buffer(
                    url, payer, variant)
                life_steps = [{"step": "upgradeBuffer",
                               "err": next(
                                   (s["err"] for s in buffer_steps
                                    if s["err"] is not None), None)}]
                # Refusals before the happy path: wrong authority
                # cannot upgrade or rotate, a checked rotation
                # without the new authority signing fails, and a
                # buffer written under another authority cannot be
                # upgraded from even by the real authority. After
                # all four, deployed bytes and authority must be
                # unchanged and the first receipt still fresh:
                # "only the authority can upgrade" shown, not
                # assumed.
                mallory = Keypair()
                new_authority = Keypair()
                refusal_steps = []
                sig, status = _send(url, payer, [payer, mallory], [
                    upgrade_instruction(program_kp, buffer_kp,
                                        payer.pubkey, mallory.pubkey)])
                refusal_steps.append({
                    "step": "upgradeWrongAuthority", "sig": sig,
                    "err": status.get("err")})
                sig, status = _send(url, payer, [payer, mallory], [
                    set_authority_instruction(
                        program_kp, mallory.pubkey,
                        new_authority.pubkey)])
                refusal_steps.append({
                    "step": "setAuthorityWrongAuthority", "sig": sig,
                    "err": status.get("err")})
                sig, status = _send(url, payer, [payer], [
                    set_authority_checked_instruction(
                        program_kp, payer.pubkey,
                        new_authority.pubkey, new_signer=False)])
                refusal_steps.append({
                    "step": "setAuthorityCheckedUnsignedNew",
                    "sig": sig, "err": status.get("err")})
                mallory_buffer_kp, mallory_buffer_steps = \
                    write_buffer(url, payer, variant,
                                 authority=mallory)
                refusal_steps.append({
                    "step": "malloryBuffer",
                    "err": next(
                        (s["err"] for s in mallory_buffer_steps
                         if s["err"] is not None), None)})
                sig, status = _send(url, payer, [payer], [
                    upgrade_instruction(program_kp,
                                        mallory_buffer_kp,
                                        payer.pubkey, payer.pubkey)])
                refusal_steps.append({
                    "step": "upgradeBufferAuthorityMismatch",
                    "sig": sig, "err": status.get("err")})
                unchanged = _read_program(
                    url, program_id,
                    lambda i: i.get("bytecode_sha256") == elf_sha
                    and i.get("upgrade_authority") == payer.address)
                refusal_receipt = _receipt_verdict(
                    url, receipt1, "fresh")
                sig, status = _send(url, payer, [payer], [
                    upgrade_instruction(program_kp, buffer_kp,
                                        payer.pubkey, payer.pubkey)])
                life_steps.append({"step": "upgrade", "sig": sig,
                                   "err": status.get("err")})
                upgraded = _read_program(
                    url, program_id,
                    lambda i: i.get("bytecode_sha256") == variant_sha)
                receipt_verdicts.append(_receipt_verdict(
                    url, receipt1, "stale"))
                receipt2 = receipt_mod.build_receipt(
                    program_id, url, label="local validator "
                    "settlement (lifecycle)", commitment="confirmed")
                receipt_verdicts.append(_receipt_verdict(
                    url, receipt2, "fresh"))
                # Execute the upgraded bytes: fresh channel, open.
                channel2_kp = Keypair()
                sig, status = _send(url, payer, [payer, channel2_kp], [(
                    chain.b58decode(SYSTEM_PROGRAM),
                    [(payer.pubkey, True, True),
                     (channel2_kp.pubkey, True, True)], create)])
                life_steps.append({"step": "createAccount2",
                                   "sig": sig,
                                   "err": status.get("err")})
                sig, status = _send(url, payer, [payer], [(
                    program_bytes,
                    [(payer.pubkey, True, True),
                     (provider, False, False),
                     (channel2_kp.pubkey, False, True)],
                    b"\x00" + struct.pack("<Q", cap))])
                life_steps.append({"step": "openAfterUpgrade",
                                   "sig": sig,
                                   "err": status.get("err")})
                sig, status = _send(
                    url, payer, [payer, new_authority], [
                        set_authority_checked_instruction(
                            program_kp, payer.pubkey,
                            new_authority.pubkey)])
                life_steps.append({"step": "rotateAuthorityChecked",
                                   "sig": sig,
                                   "err": status.get("err")})
                rotated = _read_program(
                    url, program_id,
                    lambda i: i.get("upgrade_authority")
                    == new_authority.address)
                receipt_verdicts.append(_receipt_verdict(
                    url, receipt2, "stale"))
                sig, status = _send(
                    url, payer, [payer, new_authority], [
                        set_authority_instruction(
                            program_kp, new_authority.pubkey, None)])
                life_steps.append({"step": "setAuthorityNone",
                                   "sig": sig,
                                   "err": status.get("err")})
                final = _read_program(
                    url, program_id,
                    lambda i: i.get("upgrade_authority") is None)
                receipt3 = receipt_mod.build_receipt(
                    program_id, url, label="local validator "
                    "settlement (lifecycle)", commitment="confirmed")
                receipt_verdicts.append(_receipt_verdict(
                    url, receipt3, "fresh"))
                # Enforcement, not just a null read: with the
                # authority set to none, a fresh buffer holding the
                # original ELF is offered as an upgrade signed by
                # the original deployer. The loader must refuse it
                # and the deployed bytes must stay the variant.
                buffer2_kp, buffer2_steps = write_buffer(
                    url, payer, elf)
                enforcement_steps = [{
                    "step": "upgradeBufferAfterImmutable",
                    "err": next(
                        (s["err"] for s in buffer2_steps
                         if s["err"] is not None), None)}]
                sig, status = _send(url, payer, [payer], [
                    upgrade_instruction(program_kp, buffer2_kp,
                                        payer.pubkey, payer.pubkey)])
                enforcement_steps.append({
                    "step": "upgradeAfterImmutable", "sig": sig,
                    "err": status.get("err")})
                after_rejected = _read_program(
                    url, program_id,
                    lambda i: i.get("upgrade_authority") is None
                    and i.get("bytecode_sha256") == variant_sha)
                # Loader completion on a throwaway program: the
                # main program ends immutable and has no authority
                # left to sign a close, so ExtendProgram and Close
                # run here. Extend grows ProgramData space; close
                # returns its lamports and removes the account; a
                # buffer closes the same way, after a wrong-
                # authority close refusal.
                throwaway_kp = Keypair()
                throwaway_steps = deploy_program(
                    url, payer, throwaway_kp, elf)
                loader = chain.b58decode(LOADER)
                throwaway_pd, _bump = find_program_address(
                    [throwaway_kp.pubkey], loader)
                throwaway_pd_addr = chain.b58encode(throwaway_pd)
                _lamports, space_before = _account_state(
                    url, throwaway_pd_addr)
                sig, status = _send(url, payer, [payer], [
                    extend_program_instruction(
                        throwaway_kp, payer.pubkey, 10240)])
                extend_step = {"step": "extendProgram", "sig": sig,
                               "err": status.get("err")}
                _lamports, space_after = _account_state(
                    url, throwaway_pd_addr)
                payer_before, _space = _account_state(
                    url, payer.address)
                sig, status = _send(url, payer, [payer], [
                    close_instruction(throwaway_pd, payer.pubkey,
                                      payer.pubkey,
                                      program_kp=throwaway_kp)])
                close_step = {"step": "closeProgramData",
                              "sig": sig, "err": status.get("err")}
                pd_lamports_after, pd_space_after = _account_state(
                    url, throwaway_pd_addr)
                payer_after, _space = _account_state(
                    url, payer.address)
                close_buffer_kp, _close_buffer_steps = write_buffer(
                    url, payer, b"\x7fELF")
                sig, status = _send(url, payer, [payer, mallory], [
                    close_instruction(close_buffer_kp.pubkey,
                                      payer.pubkey, mallory.pubkey)])
                close_refusal_step = {
                    "step": "closeBufferWrongAuthority", "sig": sig,
                    "err": status.get("err")}
                sig, status = _send(url, payer, [payer], [
                    close_instruction(close_buffer_kp.pubkey,
                                      payer.pubkey, payer.pubkey)])
                close_buffer_step = {"step": "closeBuffer",
                                     "sig": sig,
                                     "err": status.get("err")}
                buffer_lamports_after, _space = _account_state(
                    url, close_buffer_kp.address)
                loader_completion = {
                    "throwaway_program_id": throwaway_kp.address,
                    "deploy_err": next(
                        (s["err"] for s in throwaway_steps
                         if s["err"] is not None), None),
                    "extend": extend_step,
                    "programdata_space_before": space_before,
                    "programdata_space_after_extend": space_after,
                    "extend_grew_space": space_after
                        == space_before + 10240,
                    "close_programdata": close_step,
                    "programdata_lamports_after_close":
                        pd_lamports_after,
                    "programdata_space_after_close": pd_space_after,
                    "recipient_lamports_delta":
                        payer_after - payer_before,
                    "close_buffer_wrong_authority":
                        close_refusal_step,
                    "close_buffer": close_buffer_step,
                    "buffer_lamports_after_close":
                        buffer_lamports_after,
                    "note": "extend and close exercised on a "
                            "throwaway program; the main lifecycle "
                            "program ends immutable. ExtendProgram "
                            "is current loader behavior; a future "
                            "gate removes it and Upgrade "
                            "auto-resizes, so the claim is "
                            "observed behavior on this backend, "
                            "not a permanent interface promise",
                }
                # Pinned real Memo, SPL Token, SPL Token-2022,
                # Associated Token, and Address Lookup Table
                # ELFs, preloaded at their canonical ids at
                # validator start, executed and tied back. Each
                # ATA leg creates the associated account for the
                # mint its token leg initialized, so its CPI into
                # that token program runs against live token
                # state.
                # Per-transaction evidence where the backend
                # provides it: slot, fee, compute units, log tail
                # from getTransaction at confirmed commitment.
                # Fetched before the token legs run: a long run
                # outlives the validator's transaction history
                # window, and the earliest lifecycle signatures
                # stop resolving by the end.
                evidence_sigs = {}
                for step_list in (steps, life_steps, refusal_steps,
                                  enforcement_steps):
                    for entry in step_list:
                        if entry.get("sig"):
                            evidence_sigs[entry["step"]] = \
                                entry["sig"]
                evidence_sigs["extendProgram"] = extend_step["sig"]
                evidence_sigs["closeProgramData"] = \
                    close_step["sig"]
                tx_evidence = {
                    name: _tx_evidence(url, sig)
                    for name, sig in evidence_sigs.items()}
            preload = (
                "surfpool surfnet_setAccount cheatcode"
                if backend == "surfpool" else
                "agave genesis --bpf-program")
            if "memo" in selected:
                memo = _memo_leg(url, payer)
                memo["preload"] = preload
            if "token" in selected:
                token, mint_pubkey = _token_leg(url, payer)
                token["preload"] = preload
            if "token_2022" in selected:
                token_2022, mint_2022_pubkey = _token_leg(
                    url, payer,
                    program_id=behavior.TOKEN_2022_PROGRAM_ID,
                    fixture=TOKEN_2022_FIXTURE,
                    pin=TOKEN_2022_ELF_SHA256,
                    label="SPL Token-2022",
                    receipt_label="local validator pinned SPL "
                                  "Token-2022 (preload)",
                    mainnet_note="on mainnet the program sits "
                                 "under the upgradeable loader "
                                 "with a live upgrade authority "
                                 "(receipt spl-token-2022-2026-"
                                 "12-26-behavior), so the local "
                                 "no-authority read is the "
                                 "preload wrapping, not mainnet "
                                 "immutability")
                token_2022["preload"] = preload
            if "associated_token" in selected:
                associated_token = _ata_leg(url, payer, mint_pubkey)
                associated_token["preload"] = preload
            if "associated_token_2022" in selected:
                ata_2022 = _ata_leg(
                    url, payer, mint_2022_pubkey,
                    behavior.TOKEN_2022_PROGRAM_ID)
                ata_2022["preload"] = preload
            if "associated_token_recover_nested" in selected:
                recover_nested = _recover_nested_leg(url, payer)
                recover_nested["preload"] = preload
            if "associated_token_recover_nested_2022" in selected:
                recover_nested_2022 = _recover_nested_leg(
                    url, payer, behavior.TOKEN_2022_PROGRAM_ID)
                recover_nested_2022["preload"] = preload
            if "associated_token_recover_nested_2022_extension" \
                    in selected:
                recover_nested_2022_extension = \
                    _recover_nested_extension_leg(url, payer)
                recover_nested_2022_extension["preload"] = \
                    preload
            if "associated_token_recover_nested_destination" \
                    in selected:
                recover_nested_destination = \
                    _recover_nested_destination_leg(url, payer)
                recover_nested_destination["preload"] = preload
            if "associated_token_recover_nested_destination_2022" \
                    in selected:
                recover_nested_destination_2022 = \
                    _recover_nested_destination_leg(
                        url, payer,
                        behavior.TOKEN_2022_PROGRAM_ID)
                recover_nested_destination_2022["preload"] = \
                    preload
            if "token_multisig" in selected:
                multisig = _multisig_leg(url, payer)
                multisig["preload"] = preload
            if "token_2022_multisig" in selected:
                multisig_2022 = _multisig_leg(
                    url, payer, behavior.TOKEN_2022_PROGRAM_ID)
                multisig_2022["preload"] = preload
            if "token_multisig_authority" in selected:
                multisig_authority = _multisig_authority_leg(
                    url, payer)
                multisig_authority["preload"] = preload
            if "token_2022_multisig_authority" in selected:
                multisig_authority_2022 = \
                    _multisig_authority_leg(
                        url, payer,
                        behavior.TOKEN_2022_PROGRAM_ID)
                multisig_authority_2022["preload"] = preload
            if "token_multisig_delegate_close" in selected:
                multisig_delegate_close = \
                    _multisig_delegate_close_leg(url, payer)
                multisig_delegate_close["preload"] = preload
            if "token_2022_multisig_delegate_close" in selected:
                multisig_delegate_close_2022 = \
                    _multisig_delegate_close_leg(
                        url, payer,
                        behavior.TOKEN_2022_PROGRAM_ID)
                multisig_delegate_close_2022["preload"] = preload
            if "token_multisig_owner_delegate" in selected:
                multisig_owner_delegate = \
                    _multisig_owner_delegate_leg(url, payer)
                multisig_owner_delegate["preload"] = preload
            if "token_2022_multisig_owner_delegate" in selected:
                multisig_owner_delegate_2022 = \
                    _multisig_owner_delegate_leg(
                        url, payer,
                        behavior.TOKEN_2022_PROGRAM_ID)
                multisig_owner_delegate_2022["preload"] = preload
            if "token_multisig_set_authority" in selected:
                multisig_set_authority = \
                    _multisig_set_authority_leg(url, payer)
                multisig_set_authority["preload"] = preload
            if "token_2022_multisig_set_authority" in selected:
                multisig_set_authority_2022 = \
                    _multisig_set_authority_leg(
                        url, payer,
                        behavior.TOKEN_2022_PROGRAM_ID)
                multisig_set_authority_2022["preload"] = preload
            if "token_multisig_checked_burn" in selected:
                multisig_checked_burn = \
                    _multisig_checked_burn_leg(url, payer)
                multisig_checked_burn["preload"] = preload
            if "token_2022_multisig_checked_burn" in selected:
                multisig_checked_burn_2022 = \
                    _multisig_checked_burn_leg(
                        url, payer,
                        behavior.TOKEN_2022_PROGRAM_ID)
                multisig_checked_burn_2022["preload"] = preload
            if "token_multisig_delegate_burn" in selected:
                multisig_delegate_burn = \
                    _multisig_delegate_burn_leg(url, payer)
                multisig_delegate_burn["preload"] = preload
            if "token_2022_multisig_delegate_burn" in selected:
                multisig_delegate_burn_2022 = \
                    _multisig_delegate_burn_leg(
                        url, payer,
                        behavior.TOKEN_2022_PROGRAM_ID)
                multisig_delegate_burn_2022["preload"] = preload
            if "token_multisig_native" in selected:
                multisig_native = _multisig_native_leg(url, payer)
                multisig_native["preload"] = preload
            if "token_2022_multisig_native" in selected:
                multisig_native_2022 = _multisig_native_leg(
                    url, payer, behavior.TOKEN_2022_PROGRAM_ID)
                multisig_native_2022["preload"] = preload
            if "token_multisig_init_shapes" in selected:
                multisig_init_shapes = \
                    _multisig_init_shapes_leg(url, payer)
                multisig_init_shapes["preload"] = preload
            if "token_2022_multisig_init_shapes" in selected:
                multisig_init_shapes_2022 = \
                    _multisig_init_shapes_leg(
                        url, payer,
                        behavior.TOKEN_2022_PROGRAM_ID)
                multisig_init_shapes_2022["preload"] = preload
            if "token_multisig_account_init" in selected:
                multisig_account_init = \
                    _multisig_account_init_leg(url, payer)
                multisig_account_init["preload"] = preload
            if "token_2022_multisig_account_init" in selected:
                multisig_account_init_2022 = \
                    _multisig_account_init_leg(
                        url, payer,
                        behavior.TOKEN_2022_PROGRAM_ID)
                multisig_account_init_2022["preload"] = preload
            if "token_multisig_mint_init" in selected:
                multisig_mint_init = \
                    _multisig_mint_init_leg(url, payer)
                multisig_mint_init["preload"] = preload
            if "token_2022_multisig_mint_init" in selected:
                multisig_mint_init_2022 = \
                    _multisig_mint_init_leg(
                        url, payer,
                        behavior.TOKEN_2022_PROGRAM_ID)
                multisig_mint_init_2022["preload"] = preload
            if "token_multisig_query" in selected:
                multisig_query = _multisig_query_leg(url, payer)
                multisig_query["preload"] = preload
            if "token_2022_multisig_query" in selected:
                multisig_query_2022 = _multisig_query_leg(
                    url, payer, behavior.TOKEN_2022_PROGRAM_ID)
                multisig_query_2022["preload"] = preload
            if "token_multisig_data_shapes" in selected:
                multisig_data_shapes = \
                    _multisig_data_shapes_leg(url, payer)
                multisig_data_shapes["preload"] = preload
            if "token_2022_multisig_data_shapes" in selected:
                multisig_data_shapes_2022 = \
                    _multisig_data_shapes_leg(
                        url, payer,
                        behavior.TOKEN_2022_PROGRAM_ID)
                multisig_data_shapes_2022["preload"] = preload
            if "token_2022_multisig_extensions" in selected:
                multisig_extensions = \
                    _multisig_extension_leg(url, payer)
                multisig_extensions["preload"] = preload
            if "token_2022_multisig_default_state" in selected:
                multisig_default_state = \
                    _multisig_default_state_leg(url, payer)
                multisig_default_state["preload"] = preload
            if "token_2022_multisig_nontransferable_interest" \
                    in selected:
                multisig_nontransferable_interest = \
                    _multisig_nontransferable_interest_leg(
                        url, payer)
                multisig_nontransferable_interest["preload"] \
                    = preload
            if "token_2022_multisig_metadata_pointer" \
                    in selected:
                multisig_metadata_pointer = \
                    _multisig_metadata_pointer_leg(url, payer)
                multisig_metadata_pointer["preload"] = preload
            if "token_2022_multisig_memo_cpi_guard" \
                    in selected:
                multisig_memo_cpi_guard = \
                    _multisig_memo_cpi_guard_leg(url, payer)
                multisig_memo_cpi_guard["preload"] = preload
            if "token_2022_multisig_group_member" \
                    in selected:
                multisig_group_member = \
                    _multisig_group_member_leg(url, payer)
                multisig_group_member["preload"] = preload
            if "address_lookup_table" in selected:
                lookup_table = _lookup_table_leg(url, payer)
                lookup_table["preload"] = preload
            if "address_lookup_table_close_cap" in selected:
                lookup_table_close_cap = \
                    _lookup_table_close_cap_leg(
                        url, payer,
                        setup=alt_cooldown_setup,
                        setup_at_run_start=True)
                lookup_table_close_cap["preload"] = preload
            if "v0_lookup_table" in selected:
                v0_lookup_table = _v0_lookup_leg(url, payer)
            if "lifecycle" in selected:
                lifecycle = {
                    "variant_note": "same-length variant ELF, one "
                                    "log-string byte changed; stands "
                                    "in for a new build",
                    "variant_elf_sha256": variant_sha,
                    "steps": life_steps,
                    "upgraded_elf_sha256":
                        upgraded.get("bytecode_sha256"),
                    "receipt_stale_after_upgrade":
                        upgraded.get("bytecode_sha256") != elf_sha
                        and upgraded.get("bytecode_sha256")
                        == variant_sha,
                    "authority_after_rotation":
                        rotated.get("upgrade_authority"),
                    "receipt_stale_after_rotation":
                        rotated.get("upgrade_authority")
                        not in (None, payer.address),
                    "final_upgrade_authority":
                        final.get("upgrade_authority"),
                    "immutable_at_end":
                        final.get("upgrade_authority") is None
                        and final.get("bytecode_sha256")
                        == variant_sha,
                    "receipt_verdicts": receipt_verdicts,
                    "receipt_verdict_sequence": [
                        v["verdict"] for v in receipt_verdicts],
                    "final_receipt_authority":
                        receipt3["program"]["upgrade_authority"],
                    "enforcement_steps": enforcement_steps,
                    "upgrade_after_immutable_rejected":
                        enforcement_steps[0]["err"] is None
                        and enforcement_steps[1]["err"] is not None,
                    "elf_unchanged_after_rejected_upgrade":
                        after_rejected.get("upgrade_authority")
                        is None
                        and after_rejected.get("bytecode_sha256")
                        == variant_sha,
                    "refusal_steps": refusal_steps,
                    "refusals_all_rejected": all(
                        s["err"] is not None
                        for s in refusal_steps
                        if s["step"] != "malloryBuffer")
                        and refusal_steps[3]["err"] is None,
                    "unchanged_after_refusals":
                        unchanged.get("bytecode_sha256") == elf_sha
                        and unchanged.get("upgrade_authority")
                        == payer.address,
                    "receipt_fresh_after_refusals":
                        refusal_receipt["verdict"] == "fresh",
                    "loader_completion": loader_completion,
                    "tx_evidence": tx_evidence,
                }
            result = {
                "level": "test-validator",
                "backend": backend,
                "legs_run": list(selected),
                "labels": [
                    ("local Surfpool offline only, LiteSVM-based; "
                     "not Agave validator consensus"
                     if backend == "surfpool" else
                     "local solana-test-validator only, one node"),
                    "no mainnet state, no real funds, throwaway keys",
                    "settlement program moves no lamports/tokens; "
                    "escrow transfer is not wired",
                ],
                "validator_version": version,
                "rpc_url": url,
                "deployer": payer.address,
                "elf_sha256_checked_in": elf_sha,
                "elf_bytes": len(elf),
                "sbpf_version": sbpf_version,
            }
            if "lifecycle" in selected:
                result.update({
                    "slot": slot,
                    "program_id": program_id,
                    "deploy_steps": deploy_steps,
                    "steps": steps,
                    "channel": channel,
                    "channel_owner": acct["owner"],
                    "receipt": {
                        "tie": tie,
                        "programdata": info.get("programdata"),
                        "deployed_slot":
                            info.get("deployed_slot"),
                        "upgrade_authority":
                            info.get("upgrade_authority"),
                        "authority_is_deployer":
                            info.get("upgrade_authority")
                            == payer.address,
                        "deployed_elf_sha256":
                            info.get("bytecode_sha256"),
                        "deployed_elf_len":
                            info.get("bytecode_len"),
                        "elf_hash_matches":
                            tie["verdict"] == "match",
                    },
                    "lifecycle": lifecycle,
                })
            for name, var in LEG_RESULT_VARS.items():
                if name in selected:
                    result[name] = locals()[var]
            return result
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
            log.close()


def _token_leg_ok(leg):
    """Main-gate shape for a token leg. Pure. The extension
    sub-leg, when present (Token-2022), must agree on all
    seven cases and end with the mint closed and its
    lamports moved to the destination."""
    extension = leg.get("extension")
    return bool(
        leg.get("fixture_matches_pin")
        and leg.get("all_agree")
        and len(leg.get("cases", [])) == 25
        and all(c.get("state_match")
                for c in leg.get("cases", []))
        and leg.get("tie_verdict") == "match"
        and leg.get("receipt_verdict") == "fresh"
        and (leg.get("readback") or {}).get(
            "bytecode_sha256") == leg.get("pin_sha256")
        and (leg.get("readback") or {}).get(
            "upgrade_authority") is None
        and leg.get("dst_closed")
        and (extension is None or (
            extension.get("all_agree")
            and len(extension.get("cases", [])) == 7
            and all(c.get("state_match")
                    for c in extension.get("cases", []))
            and extension.get("mint_closed")
            and extension.get("destination_lamports_delta")
            == extension.get("mint_lamports_before_close")
            and extension.get("mint_lamports_before_close"))))


def _ata_leg_ok(leg, token_program_id):
    """Main-gate shape for an ATA leg against one token
    program. Pure."""
    return bool(
        leg.get("fixture_matches_pin")
        and leg.get("all_agree")
        and leg.get("token_program_id") == token_program_id
        and len(leg.get("cases", [])) == 3
        and leg.get("tie_verdict") == "match"
        and leg.get("receipt_verdict") == "fresh"
        and (leg.get("readback") or {}).get(
            "bytecode_sha256") == leg.get("pin_sha256")
        and (leg.get("readback") or {}).get(
            "upgrade_authority") is None
        and leg.get("cpi_max_depth") == 2
        and set(leg.get("cpi_inner_program_ids") or []) == {
            token_program_id, SYSTEM_PROGRAM}
        and len(leg.get("return_data") or []) == 1
        and leg["return_data"][0].get("program_id")
            == token_program_id
        and leg.get("account_owner") == token_program_id
        and leg.get("account_bytes_match")
        and leg.get("account_data_len")
            == leg.get("expected_account_data_len")
        and leg.get("account_data_len") == (
            behavior.ACCOUNT_LEN + 5
            if token_program_id
            == behavior.TOKEN_2022_PROGRAM_ID
            else behavior.ACCOUNT_LEN)
        and leg.get("unchanged_after_refusal_and_idempotent"))


def _recover_nested_leg_ok(
        leg, token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Main-gate shape for a RecoverNested leg against
    one token program. Pure. Six refusals leave every
    watched account unchanged; the recovery closes the
    nested account, adds its full balance onto the
    destination's, leaves the owner ATA untouched, and
    moves the nested rent to the wallet, which signed.
    The account length must match the token program:
    170 bytes with the ImmutableOwner tail for
    Token-2022, 165 for SPL Token."""
    cases = leg.get("cases") or []
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("wallet_signed") is True
        and leg.get("token_program_id") == token_program_id
        and leg.get("account_data_len") == (
            behavior.ACCOUNT_LEN + 5 if is_2022
            else behavior.ACCOUNT_LEN)
        and leg.get("extension_tail_hex") == (
            "0207000000" if is_2022 else "")
        and [c.get("label") for c in cases] == [
            "recover-wrong-wallet",
            "recover-wrong-destination",
            "recover-wrong-owner-mint",
            "recover-wrong-nested-mint",
            "recover-unsigned-wallet",
            "recover-wrong-token-program",
            "recover-nested"]
        and [c.get("actual_ok") for c in cases]
        == [False, False, False, False, False, False, True]
        and all(c.get("unchanged") for c in cases[:-1])
        and leg.get("nested_closed")
        and leg.get("nested_lamports_before")
        and leg.get("wallet_lamports_delta")
        == leg.get("nested_lamports_before")
        and leg.get("destination_bytes_match")
        and leg.get("destination_amount_after")
        == (leg.get("destination_amount_before") or 0)
        + (leg.get("nested_amount") or 0)
        and leg.get("owner_ata_unchanged")
        and leg.get("cpi_max_depth") == 2
        and leg.get("cpi_inner_program_ids")
        == [token_program_id]
        and leg.get("inner_instruction_count") == 2)

def _recover_nested_extension_leg_ok(leg):
    """Main-gate shape for the RecoverNested extension
    leg. Pure. Six refusals leave every watched account
    (both extension mints included) unchanged; the
    recovery closes the nested 182-byte ATA, adds its
    balance minus the withheld transfer fee onto the
    destination's pre-existing balance with the fee in
    its TransferFeeAmount tail, leaves the owner ATA and
    both 278-byte mints untouched, and moves the nested
    rent to the wallet, which signed."""
    cases = leg.get("cases") or []
    fee = extension_fee(RECOVER_EXT_NESTED_AMOUNT)
    expected_tail = (
        bytes([2]) + struct.pack("<HH", 7, 0)
        + struct.pack("<HH", 2, 8)
        + struct.pack("<Q", fee)).hex()
    expected_nested_tail = (
        bytes([2]) + struct.pack("<HH", 7, 0)
        + struct.pack("<HH", 2, 8)
        + struct.pack("<Q", 0)).hex()
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("wallet_signed") is True
        and leg.get("token_program_id")
            == behavior.TOKEN_2022_PROGRAM_ID
        and leg.get("account_data_len") == EXT_ATA_LEN
        and leg.get("mint_len") == RECOVER_EXT_MINT_LEN
        and leg.get("fee_basis_points")
            == EXT_FEE_BASIS_POINTS
        and leg.get("fee_maximum") == EXT_FEE_MAXIMUM
        and leg.get("extension_authority")
            not in (None, leg.get("wallet"))
        and [c.get("label") for c in cases] == [
            "recover-wrong-wallet",
            "recover-wrong-destination",
            "recover-wrong-owner-mint",
            "recover-wrong-nested-mint",
            "recover-unsigned-wallet",
            "recover-wrong-token-program",
            "recover-nested"]
        and [c.get("actual_ok") for c in cases]
        == [False, False, False, False, False, False, True]
        and all(c.get("unchanged") for c in cases[:-1])
        and leg.get("nested_closed")
        and leg.get("nested_lamports_before")
        and leg.get("wallet_lamports_delta")
        == leg.get("nested_lamports_before")
        and leg.get("destination_bytes_match")
        and leg.get("owner_amount") == RECOVER_OWNER_AMOUNT
        and leg.get("nested_amount")
            == RECOVER_EXT_NESTED_AMOUNT
        and leg.get("destination_amount_before")
            == RECOVER_DESTINATION_AMOUNT
        and leg.get("recovery_fee") == fee
        and leg.get("destination_amount_after")
        == RECOVER_DESTINATION_AMOUNT
        + RECOVER_EXT_NESTED_AMOUNT - fee
        and leg.get("destination_withheld_before") == 0
        and leg.get("destination_withheld_after") == fee
        and leg.get("nested_tail_hex_before")
            == expected_nested_tail
        and leg.get("destination_tail_hex") == expected_tail
        and leg.get("expected_destination_tail_hex")
            == expected_tail
        and leg.get("owner_ata_unchanged")
        and leg.get("mints_unchanged")
        and leg.get("mint_bytes_match")
            == {"owner_mint": True, "nested_mint": True}
        and leg.get("cpi_max_depth") == 2
        and leg.get("cpi_inner_program_ids")
            == [behavior.TOKEN_2022_PROGRAM_ID]
        and leg.get("inner_instruction_count") == 2)


def _recover_nested_destination_leg_ok(
        leg, token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Main-gate shape for a RecoverNested destination
    leg against one token program. Pure. The five
    scenarios and their steps must match the pure spec
    exactly: a missing or lamport-funded-only
    destination refuses the recovery unchanged with
    the token program's own error kind and one inner
    instruction (the refused transfer), zero nested
    balance included; the caller's Create then lands
    the destination and the same recovery succeeds
    with two inner instructions; a zero-balance
    recovery leaves the destination balance exact;
    re-recovering after the close refuses IllegalOwner
    with no CPI. Every scenario ends with the nested
    account closed, the destination at its starting
    balance plus the nested amount on modeled bytes,
    the nested rent in the wallet, and the owner ATA
    and both mints untouched. The destination's final
    lamports are the ATA rent, except the
    lamport-funded scenario, which keeps its funded
    lamports through the Create and the recovery."""
    specs = recover_nested_destination_scenarios(
        token_program_id)
    cases = leg.get("cases") or []
    summaries = leg.get("scenarios") or []
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    expected_steps = [
        (spec["name"], step) for spec in specs
        for step in spec["steps"]]
    if len(cases) != len(expected_steps) or \
            len(summaries) != len(specs):
        return False
    for case, (name, step) in zip(cases, expected_steps, strict=True):
        if not (
                case.get("scenario") == name
                and case.get("label") == step["label"]
                and case.get("action") == step["action"]
                and case.get("expect_ok") == step["expect_ok"]
                and case.get("actual_ok") == step["expect_ok"]
                and case.get("error_kind")
                == step["error_kind"]
                and case.get("state_match")
                and case.get("unchanged")
                == (not step["expect_ok"])
                and (step["inner_instructions"] is None
                     or case.get("inner_instruction_count")
                     == step["inner_instructions"])
                and (step["action"] != "recover"
                     or not step["expect_ok"]
                     or (case.get("cpi_max_depth") == 2
                         and case.get(
                             "cpi_inner_program_ids")
                         == [token_program_id]))):
            return False
    for summary, spec in zip(summaries, specs, strict=True):
        if not (
                summary.get("name") == spec["name"]
                and summary.get("nested_amount")
                == spec["nested_amount"]
                and summary.get("destination_mode")
                == spec["destination_mode"]
                and summary.get("destination_amount_before")
                == spec["destination_amount"]
                and summary.get("destination_amount_after")
                == spec["destination_amount"]
                + spec["nested_amount"]
                and (summary.get("destination_decoded")
                     or {}).get("amount")
                == spec["destination_amount"]
                + spec["nested_amount"]
                and summary.get("destination_bytes_match")
                and summary.get("nested_closed")
                and summary.get("nested_lamports_before")
                and summary.get("wallet_lamports_delta")
                == summary.get("nested_lamports_before")
                and summary.get("destination_lamports_after")
                == (RECOVER_DESTINATION_FUNDED_LAMPORTS
                    if spec["destination_mode"]
                    == "lamport_funded"
                    else summary.get(
                        "nested_lamports_before"))
                and summary.get("destination_lamports_before")
                == (RECOVER_DESTINATION_FUNDED_LAMPORTS
                    if spec["destination_mode"]
                    == "lamport_funded"
                    else summary.get(
                        "nested_lamports_before")
                    if spec["destination_mode"]
                    == "pre_created" else 0)
                and summary.get("owner_ata_unchanged")
                and summary.get("mints_unchanged")
                and summary.get("pre_state_match")
                and summary.get("final_state_match")):
            return False
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("wallet_signed") is True
        and leg.get("token_program_id") == token_program_id
        and leg.get("account_data_len") == (
            behavior.ACCOUNT_LEN + 5 if is_2022
            else behavior.ACCOUNT_LEN)
        and leg.get("extension_tail_hex") == (
            "0207000000" if is_2022 else "")
        and leg.get("owner_amount") == RECOVER_OWNER_AMOUNT
        and leg.get("nested_amount")
        == RECOVER_NESTED_AMOUNT
        and leg.get("destination_funded_lamports")
        == RECOVER_DESTINATION_FUNDED_LAMPORTS
        and len({s.get("wallet") for s in summaries})
        == len(specs)
        and len({s.get("nested_ata") for s in summaries})
        == len(specs))


def _multisig_leg_ok(
        leg, token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Main-gate shape for a multisig authority leg
    against one token program. Pure. The zero-threshold,
    re-initialization, over-threshold, and five
    2-of-3 transfer refusals leave every watched account
    unchanged and state-matched; the 4-of-3
    initialization succeeds (the pinned bytes do not
    refuse a threshold above the member count), the
    2-of-3 initialization succeeds, and the two
    two-member transfers move the modeled amounts onto
    the destination's pre-existing balance, while the
    over-threshold source keeps its full balance."""
    cases = leg.get("cases") or []
    over = leg.get("over_multisig_decoded") or {}
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id") == token_program_id
        and leg.get("multisig_len") == MULTISIG_LEN
        and leg.get("multisig_m") == MULTISIG_M
        and leg.get("multisig_n") == 3
        and leg.get("over_multisig_m") == MULTISIG_OVER_M
        and leg.get("over_multisig_n") == 3
        and over.get("m") == MULTISIG_OVER_M
        and over.get("n") == 3
        and over.get("initialized") is True
        and over.get("members") == leg.get("members")
        and len(leg.get("members") or []) == 3
        and len(set(leg.get("members") or [])) == 3
        and leg.get("src_owner")
            == leg.get("multisig_account")
        and leg.get("over_src_owner")
            == leg.get("over_multisig_account")
        and leg.get("multisig_account")
            != leg.get("over_multisig_account")
        and [c.get("label") for c in cases] == [
            "initialize-multisig-threshold-zero",
            "initialize-multisig-threshold-above-members",
            "transfer-over-threshold-all-members",
            "transfer-over-threshold-duplicate-member",
            "initialize-multisig",
            "reinitialize-multisig",
            "transfer-one-member",
            "transfer-member-and-nonmember",
            "transfer-unsigned-second-member",
            "transfer-duplicate-member",
            "transfer-wrong-authority",
            "transfer-two-members",
            "transfer-other-two-members"]
        and [c.get("actual_ok") for c in cases] == [
            False, True, False, False, True, False, False,
            False, False, False, False, True, True]
        and [c.get("error_kind") for c in cases] == [
            "Custom", None, "MissingRequiredSignature",
            "MissingRequiredSignature", None, "Custom",
            "MissingRequiredSignature",
            "MissingRequiredSignature",
            "MissingRequiredSignature",
            "MissingRequiredSignature", "Custom",
            None, None]
        and [c.get("signers") for c in cases] == [
            [], [],
            ["member_a", "member_b", "member_c"],
            ["member_a", "member_b", "member_c"],
            [], [], ["member_a"],
            ["member_a", "mallory"], ["member_a"],
            ["member_a"], ["member_a", "member_b"],
            ["member_a", "member_b"],
            ["member_b", "member_c"]]
        and all(c.get("state_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and leg.get("multisig_bytes_match")
        and leg.get("over_multisig_bytes_match")
        and leg.get("src_bytes_match")
        and leg.get("over_src_bytes_match")
        and leg.get("dst_bytes_match")
        and leg.get("src_amount_before")
            == MULTISIG_SRC_AMOUNT
        and leg.get("over_src_amount")
            == MULTISIG_OVER_SRC_AMOUNT
        and leg.get("dst_amount_before")
            == MULTISIG_DST_AMOUNT_BEFORE
        and leg.get("src_amount_after") == (
            MULTISIG_SRC_AMOUNT - MULTISIG_FIRST_AMOUNT
            - MULTISIG_SECOND_AMOUNT)
        and leg.get("dst_amount_after") == (
            MULTISIG_DST_AMOUNT_BEFORE
            + MULTISIG_FIRST_AMOUNT
            + MULTISIG_SECOND_AMOUNT)
        and (leg.get("src_decoded") or {}).get("amount")
            == leg.get("src_amount_after")
        and (leg.get("over_src_decoded") or {}).get("amount")
            == MULTISIG_OVER_SRC_AMOUNT
        and (leg.get("dst_decoded") or {}).get("amount")
            == leg.get("dst_amount_after"))


def _multisig_authority_leg_ok(
        leg, token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Main-gate shape for a multisig mint/freeze
    authority leg against one token program. Pure.
    The threshold refusals on MintTo, FreezeAccount,
    ThawAccount, and SetAuthority, the frozen-source
    transfer, and the former multisig's mint attempt
    leave every watched account unchanged and
    state-matched; two different member pairs mint,
    two members freeze and thaw, two members rotate
    the mint authority to a single key that then
    mints, and the multisig still freezes and thaws
    after that rotation, so the freeze authority did
    not move with the mint authority."""
    cases = leg.get("cases") or []
    mint_decoded = leg.get("mint_decoded") or {}
    supply_after = (MULTISIG_AUTHORITY_FIRST_MINT
                    + MULTISIG_AUTHORITY_SECOND_MINT
                    + MULTISIG_AUTHORITY_ROTATED_MINT)
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id") == token_program_id
        and leg.get("multisig_len") == MULTISIG_LEN
        and leg.get("multisig_m") == MULTISIG_M
        and leg.get("multisig_n") == 3
        and len(leg.get("members") or []) == 3
        and len(set(leg.get("members") or [])) == 3
        and leg.get("mint_authority_before")
            == leg.get("multisig_account")
        and leg.get("freeze_authority")
            == leg.get("multisig_account")
        and leg.get("mint_authority_after")
            == leg.get("new_authority")
        and leg.get("new_authority")
            != leg.get("multisig_account")
        and leg.get("new_authority")
            not in (leg.get("members") or [])
        and leg.get("src_owner") == leg.get("dst_owner")
        and leg.get("src_owner")
            != leg.get("multisig_account")
        and [c.get("label") for c in cases] == [
            "mint-one-member",
            "mint-member-and-nonmember",
            "mint-duplicate-member",
            "mint-two-members",
            "mint-other-two-members",
            "freeze-one-member",
            "freeze-two-members",
            "transfer-from-frozen",
            "thaw-one-member",
            "thaw-two-members",
            "set-mint-authority-one-member",
            "set-mint-authority-two-members",
            "mint-by-former-multisig",
            "mint-by-new-authority",
            "freeze-after-mint-rotation-two-members",
            "thaw-after-mint-rotation-two-members"]
        and [c.get("actual_ok") for c in cases] == [
            False, False, False, True, True, False, True,
            False, False, True, False, True, False, True,
            True, True]
        and [c.get("error_kind") for c in cases] == [
            "MissingRequiredSignature",
            "MissingRequiredSignature",
            "MissingRequiredSignature", None, None,
            "MissingRequiredSignature", None, "Custom",
            "MissingRequiredSignature", None,
            "MissingRequiredSignature", None, "Custom",
            None, None, None]
        and [c.get("signers") for c in cases] == [
            ["member_a"], ["member_a", "mallory"],
            ["member_a"], ["member_a", "member_b"],
            ["member_b", "member_c"], ["member_a"],
            ["member_a", "member_c"], ["holder"],
            ["member_b"], ["member_a", "member_b"],
            ["member_c"], ["member_a", "member_c"],
            ["member_a", "member_b"], ["new_authority"],
            ["member_b", "member_c"],
            ["member_a", "member_c"]]
        and all(c.get("state_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and leg.get("multisig_bytes_match")
        and leg.get("mint_bytes_match")
        and leg.get("src_bytes_match")
        and leg.get("dst_bytes_match")
        and leg.get("first_mint")
            == MULTISIG_AUTHORITY_FIRST_MINT
        and leg.get("second_mint")
            == MULTISIG_AUTHORITY_SECOND_MINT
        and leg.get("rotated_mint")
            == MULTISIG_AUTHORITY_ROTATED_MINT
        and leg.get("supply_after") == supply_after
        and leg.get("src_amount_after") == supply_after
        and leg.get("dst_amount_after") == 0
        and leg.get("src_state_after") == 1
        and mint_decoded.get("supply") == supply_after
        and mint_decoded.get("mint_authority")
            == leg.get("new_authority")
        and mint_decoded.get("freeze_authority")
            == leg.get("multisig_account")
        and (leg.get("src_decoded") or {}).get("amount")
            == supply_after
        and (leg.get("src_decoded") or {}).get("state") == 1
        and (leg.get("dst_decoded") or {}).get("amount")
            == 0)


def _multisig_delegate_close_leg_ok(
        leg, token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Main-gate shape for a multisig delegate/close
    authority leg against one token program. Pure.
    The threshold refusals on delegate TransferChecked
    and CloseAccount, the over-delegated-amount
    transfer, the post-revoke delegate transfer, the
    holder's close attempt after setting the close
    authority, the one-member close-authority
    rotation, and the former multisig's close attempt
    leave every watched account unchanged and
    state- and lamports-matched; two different member
    pairs spend under the delegate within the
    approved amount, the holder revokes and drains,
    two members rotate the close authority to a
    single key, and that key closes the empty source,
    its rent landing in the rent destination."""
    cases = leg.get("cases") or []
    mint_decoded = leg.get("mint_decoded") or {}
    supply = (MULTISIG_DELEGATE_SRC_AMOUNT
              + MULTISIG_DELEGATE_DST_AMOUNT_BEFORE)
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id") == token_program_id
        and leg.get("multisig_len") == MULTISIG_LEN
        and leg.get("multisig_m") == MULTISIG_M
        and leg.get("multisig_n") == 3
        and len(leg.get("members") or []) == 3
        and len(set(leg.get("members") or [])) == 3
        and leg.get("delegate_account")
            == leg.get("multisig_account")
        and leg.get("close_authority_set_to")
            == leg.get("multisig_account")
        and leg.get("close_authority_after")
            == leg.get("new_authority")
        and leg.get("new_authority")
            != leg.get("multisig_account")
        and leg.get("new_authority")
            not in (leg.get("members") or [])
        and leg.get("src_owner") == leg.get("dst_owner")
        and leg.get("src_owner")
            != leg.get("multisig_account")
        and leg.get("rent_destination")
            not in (leg.get("src"), leg.get("dst"),
                    leg.get("multisig_account"))
        and [c.get("label") for c in cases] == [
            "approve-multisig-delegate",
            "delegate-transfer-one-member",
            "delegate-transfer-member-and-nonmember",
            "delegate-transfer-duplicate-member",
            "delegate-transfer-two-members",
            "delegate-transfer-over-delegated-amount",
            "delegate-transfer-other-two-members",
            "revoke-delegate-by-holder",
            "delegate-transfer-after-revoke",
            "transfer-all-back-by-holder",
            "set-close-authority-by-holder",
            "close-by-holder",
            "close-one-member",
            "close-member-and-nonmember",
            "close-duplicate-member",
            "set-close-authority-one-member",
            "set-close-authority-two-members",
            "close-by-former-multisig",
            "close-by-new-authority"]
        and [c.get("actual_ok") for c in cases] == [
            True, False, False, False, True, False, True,
            True, False, True, True, False, False, False,
            False, False, True, False, True]
        and [c.get("error_kind") for c in cases] == [
            None, "MissingRequiredSignature",
            "MissingRequiredSignature",
            "MissingRequiredSignature", None, "Custom",
            None, None, "Custom", None, None, "Custom",
            "MissingRequiredSignature",
            "MissingRequiredSignature",
            "MissingRequiredSignature",
            "MissingRequiredSignature", None, "Custom",
            None]
        and [c.get("signers") for c in cases] == [
            ["holder"], ["member_a"],
            ["member_a", "mallory"], ["member_a"],
            ["member_a", "member_b"],
            ["member_b", "member_c"],
            ["member_b", "member_c"], ["holder"],
            ["member_a", "member_b"], ["holder"],
            ["holder"], ["holder"], ["member_a"],
            ["member_a", "mallory"], ["member_a"],
            ["member_c"], ["member_a", "member_c"],
            ["member_a", "member_b"], ["new_authority"]]
        and all(c.get("state_match")
                and c.get("lamports_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and leg.get("multisig_bytes_match")
        and leg.get("mint_bytes_match")
        and leg.get("src_bytes_match")
        and leg.get("dst_bytes_match")
        and leg.get("approved_amount")
            == MULTISIG_DELEGATE_APPROVED_AMOUNT
        and leg.get("first_amount")
            == MULTISIG_DELEGATE_FIRST_AMOUNT
        and leg.get("second_amount")
            == MULTISIG_DELEGATE_SECOND_AMOUNT
        and leg.get("src_amount_before")
            == MULTISIG_DELEGATE_SRC_AMOUNT
        and leg.get("dst_amount_before")
            == MULTISIG_DELEGATE_DST_AMOUNT_BEFORE
        and leg.get("supply_after") == supply
        and leg.get("src_amount_after") == 0
        and leg.get("dst_amount_after") == supply
        and leg.get("src_closed") is True
        and leg.get("src_decoded") is None
        and mint_decoded.get("supply") == supply
        and (leg.get("dst_decoded") or {}).get("amount")
            == supply
        and leg.get("rent_destination_lamports_before") == 0
        and leg.get("rent_destination_lamports_after")
            == leg.get("src_lamports_before_close")
        and leg.get("rent_destination_lamports_delta")
            == leg.get("src_lamports_before_close")
        and (leg.get("src_lamports_before_close") or 0) > 0)


def _multisig_owner_delegate_leg_ok(
        leg, token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Main-gate shape for a multisig-owner
    approve/revoke leg against one token program.
    Pure. The threshold refusals on Approve and
    Revoke, the over-delegated and
    over-overwritten-amount delegate transfers, the
    post-revoke delegate transfer, and the one-member
    owner transfer leave every watched account
    unchanged and state- and lamports-matched; two
    distinct members approve, overwrite, revoke, and
    re-approve the single-key delegate, the delegate
    spends within each approved amount (the full
    re-approved amount clearing it), and two members
    transfer the remainder as owner."""
    cases = leg.get("cases") or []
    mint_decoded = leg.get("mint_decoded") or {}
    supply = (MULTISIG_OWNER_DELEGATE_SRC_AMOUNT
              + MULTISIG_OWNER_DELEGATE_DST_AMOUNT_BEFORE)
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id") == token_program_id
        and leg.get("multisig_len") == MULTISIG_LEN
        and leg.get("multisig_m") == MULTISIG_M
        and leg.get("multisig_n") == 3
        and len(leg.get("members") or []) == 3
        and len(set(leg.get("members") or [])) == 3
        and leg.get("src_owner")
            == leg.get("multisig_account")
        and leg.get("dst_owner")
            != leg.get("multisig_account")
        and leg.get("delegate_account")
            != leg.get("multisig_account")
        and leg.get("delegate_account")
            not in (leg.get("members") or [])
        and [c.get("label") for c in cases] == [
            "approve-one-member",
            "approve-member-and-nonmember",
            "approve-duplicate-member",
            "approve-two-members",
            "delegate-transfer-over-delegated-amount",
            "delegate-transfer",
            "approve-overwrite-two-members",
            "delegate-transfer-over-overwritten-amount",
            "revoke-one-member",
            "revoke-member-and-nonmember",
            "revoke-duplicate-member",
            "revoke-two-members",
            "delegate-transfer-after-revoke",
            "approve-again-two-members",
            "delegate-transfer-full-delegated-amount",
            "owner-transfer-one-member",
            "owner-transfer-two-members"]
        and [c.get("actual_ok") for c in cases] == [
            False, False, False, True, False, True, True,
            False, False, False, False, True, False, True,
            True, False, True]
        and [c.get("error_kind") for c in cases] == [
            "MissingRequiredSignature",
            "MissingRequiredSignature",
            "MissingRequiredSignature", None, "Custom",
            None, None, "Custom",
            "MissingRequiredSignature",
            "MissingRequiredSignature",
            "MissingRequiredSignature", None, "Custom",
            None, None, "MissingRequiredSignature", None]
        and [c.get("signers") for c in cases] == [
            ["member_a"], ["member_a", "mallory"],
            ["member_a"], ["member_a", "member_b"],
            ["delegate"], ["delegate"],
            ["member_b", "member_c"], ["delegate"],
            ["member_a"], ["member_a", "mallory"],
            ["member_b"], ["member_b", "member_c"],
            ["delegate"], ["member_a", "member_c"],
            ["delegate"], ["member_a"],
            ["member_a", "member_b"]]
        and all(c.get("state_match")
                and c.get("lamports_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and leg.get("multisig_bytes_match")
        and leg.get("mint_bytes_match")
        and leg.get("src_bytes_match")
        and leg.get("dst_bytes_match")
        and leg.get("approved_amount")
            == MULTISIG_OWNER_DELEGATE_APPROVED_AMOUNT
        and leg.get("first_amount")
            == MULTISIG_OWNER_DELEGATE_FIRST_AMOUNT
        and leg.get("overwrite_amount")
            == MULTISIG_OWNER_DELEGATE_OVERWRITE_AMOUNT
        and leg.get("reapproved_amount")
            == MULTISIG_OWNER_DELEGATE_REAPPROVED_AMOUNT
        and leg.get("src_amount_before")
            == MULTISIG_OWNER_DELEGATE_SRC_AMOUNT
        and leg.get("dst_amount_before")
            == MULTISIG_OWNER_DELEGATE_DST_AMOUNT_BEFORE
        and leg.get("supply_after") == supply
        and leg.get("src_amount_after") == 0
        and leg.get("dst_amount_after") == supply
        and mint_decoded.get("supply") == supply
        and (leg.get("src_decoded") or {}).get("amount") == 0
        and (leg.get("src_decoded") or {}).get("delegate")
            is None
        and (leg.get("src_decoded") or {}).get(
            "delegated_amount") == 0
        and (leg.get("src_decoded") or {}).get("owner")
            == leg.get("multisig_account")
        and (leg.get("dst_decoded") or {}).get("amount")
            == supply)


def _multisig_set_authority_leg_ok(
        leg, token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Main-gate shape for a multisig set-authority
    variants leg against one token program. Pure.
    The threshold refusals on rotating the freeze
    authority, setting the close authority, rotating
    the account owner, and clearing the mint and
    freeze authorities, the former-multisig freeze
    and transfer, the frozen owner rotation, the
    owner clearing a set close authority, and every
    act-or-reset attempt after an authority is
    cleared leave every watched account unchanged
    and state- and lamports-matched; two distinct
    members rotate, set, and clear each authority,
    and the mint and freeze authorities end
    cleared."""
    cases = leg.get("cases") or []
    mint_decoded = leg.get("mint_decoded") or {}
    supply = (MULTISIG_SET_AUTHORITY_SRC_AMOUNT
              + MULTISIG_SET_AUTHORITY_DST_AMOUNT_BEFORE)
    src_after = (MULTISIG_SET_AUTHORITY_SRC_AMOUNT
                 - MULTISIG_SET_AUTHORITY_TRANSFER_AMOUNT)
    dst_after = (MULTISIG_SET_AUTHORITY_DST_AMOUNT_BEFORE
                 + MULTISIG_SET_AUTHORITY_TRANSFER_AMOUNT)
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id") == token_program_id
        and leg.get("multisig_len") == MULTISIG_LEN
        and leg.get("multisig_m") == MULTISIG_M
        and leg.get("multisig_n") == 3
        and len(leg.get("members") or []) == 3
        and len(set(leg.get("members") or [])) == 3
        and leg.get("src_owner_before")
            == leg.get("multisig_account")
        and leg.get("src_owner_after")
            == leg.get("holder_account")
        and leg.get("src_owner_after")
            != leg.get("multisig_account")
        and leg.get("dst_owner") == leg.get("holder_account")
        and leg.get("freeze_authority_account")
            != leg.get("multisig_account")
        and leg.get("freeze_authority_account")
            not in (leg.get("members") or [])
        and leg.get("close_authority_account")
            != leg.get("multisig_account")
        and leg.get("close_authority_account")
            not in (leg.get("members") or [])
        and leg.get("freeze_authority_account")
            != leg.get("close_authority_account")
        and [c.get("label") for c in cases] == [
            "set-freeze-authority-one-member",
            "set-freeze-authority-member-and-nonmember",
            "set-freeze-authority-duplicate-member",
            "set-freeze-authority-two-members",
            "freeze-by-former-multisig",
            "freeze-by-new-authority",
            "set-account-owner-while-frozen",
            "thaw-by-new-authority",
            "set-close-authority-one-member",
            "set-close-authority-two-members",
            "clear-close-authority-by-owner",
            "clear-close-authority-by-close-authority",
            "set-account-owner-one-member",
            "set-account-owner-duplicate-member",
            "set-account-owner-two-members",
            "transfer-by-former-multisig-owner",
            "transfer-by-new-owner",
            "clear-mint-authority-one-member",
            "clear-mint-authority-duplicate-member",
            "clear-mint-authority-two-members",
            "mint-by-former-multisig",
            "set-mint-authority-after-clear",
            "set-freeze-authority-back-by-single-key",
            "clear-freeze-authority-one-member",
            "clear-freeze-authority-two-members",
            "freeze-after-clear",
            "set-freeze-authority-after-clear"]
        and [c.get("actual_ok") for c in cases] == [
            False, False, False, True, False, True, False,
            True, False, True, False, True, False, False,
            True, False, True, False, False, True, False,
            False, True, False, True, False, False]
        and [c.get("error_kind") for c in cases] == [
            "MissingRequiredSignature",
            "MissingRequiredSignature",
            "MissingRequiredSignature", None, "Custom",
            None, "Custom", None,
            "MissingRequiredSignature", None, "Custom",
            None, "MissingRequiredSignature",
            "MissingRequiredSignature", None, "Custom",
            None, "MissingRequiredSignature",
            "MissingRequiredSignature", None, "Custom",
            "Custom", None, "MissingRequiredSignature",
            None, "Custom", "Custom"]
        and [c.get("signers") for c in cases] == [
            ["member_a"], ["member_a", "mallory"],
            ["member_a"], ["member_a", "member_b"],
            ["member_a", "member_b"], ["freeze_key"],
            ["member_a", "member_b"], ["freeze_key"],
            ["member_c"], ["member_a", "member_c"],
            ["member_a", "member_b"], ["close_key"],
            ["member_a"], ["member_b"],
            ["member_b", "member_c"],
            ["member_a", "member_b"], ["holder"],
            ["member_a"], ["member_c"],
            ["member_a", "member_c"],
            ["member_a", "member_b"],
            ["member_a", "member_b"], ["freeze_key"],
            ["member_b"], ["member_b", "member_c"],
            ["member_a", "member_b"],
            ["member_a", "member_b"]]
        and all(c.get("state_match")
                and c.get("lamports_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and leg.get("multisig_bytes_match")
        and leg.get("mint_bytes_match")
        and leg.get("src_bytes_match")
        and leg.get("dst_bytes_match")
        and leg.get("transfer_amount")
            == MULTISIG_SET_AUTHORITY_TRANSFER_AMOUNT
        and leg.get("src_amount_before")
            == MULTISIG_SET_AUTHORITY_SRC_AMOUNT
        and leg.get("dst_amount_before")
            == MULTISIG_SET_AUTHORITY_DST_AMOUNT_BEFORE
        and leg.get("supply_after") == supply
        and leg.get("src_amount_after") == src_after
        and leg.get("dst_amount_after") == dst_after
        and leg.get("mint_authority_after") is None
        and leg.get("freeze_authority_after") is None
        and leg.get("close_authority_after") is None
        and mint_decoded.get("supply") == supply
        and mint_decoded.get("mint_authority") is None
        and mint_decoded.get("freeze_authority") is None
        and (leg.get("src_decoded") or {}).get("amount")
            == src_after
        and (leg.get("src_decoded") or {}).get("owner")
            == leg.get("holder_account")
        and (leg.get("src_decoded") or {}).get(
            "close_authority") is None
        and (leg.get("dst_decoded") or {}).get("amount")
            == dst_after)


def _multisig_checked_burn_leg_ok(
        leg, token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Main-gate shape for a multisig checked/burn
    leg against one token program. Pure. The
    threshold and wrong-decimals refusals on
    MintToChecked and ApproveChecked, the delegate
    burns past the delegated amount and with the
    wrong decimals, the former delegate's burn, the
    threshold, wrong-decimals, and over-balance
    refusals on owner Burn/BurnChecked, and the
    frozen MintToChecked/BurnChecked leave every
    watched account unchanged and state- and
    lamports-matched; two distinct members mint and
    approve checked, the delegate burns itself
    clear, two members burn both ways, and supply
    ends as source plus destination."""
    cases = leg.get("cases") or []
    mint_decoded = leg.get("mint_decoded") or {}
    src_after = (
        MULTISIG_CHECKED_BURN_MINTED_AMOUNT
        - MULTISIG_CHECKED_BURN_APPROVED_AMOUNT
        - MULTISIG_CHECKED_BURN_OWNER_BURN_AMOUNT
        - MULTISIG_CHECKED_BURN_OWNER_BURN_CHECKED_AMOUNT
        + MULTISIG_CHECKED_BURN_REFUSAL_AMOUNT)
    supply = (src_after
              + MULTISIG_CHECKED_BURN_DST_AMOUNT_BEFORE)
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id") == token_program_id
        and leg.get("multisig_len") == MULTISIG_LEN
        and leg.get("multisig_m") == MULTISIG_M
        and leg.get("multisig_n") == 3
        and len(leg.get("members") or []) == 3
        and len(set(leg.get("members") or [])) == 3
        and leg.get("src_owner") == leg.get("multisig_account")
        and leg.get("dst_owner") == leg.get("holder_account")
        and leg.get("dst_owner") != leg.get("multisig_account")
        and leg.get("delegate_account")
            != leg.get("multisig_account")
        and leg.get("delegate_account")
            not in (leg.get("members") or [])
        and [c.get("label") for c in cases] == [
            "mint-checked-one-member",
            "mint-checked-member-and-nonmember",
            "mint-checked-duplicate-member",
            "mint-checked-wrong-decimals",
            "mint-checked-two-members",
            "approve-checked-one-member",
            "approve-checked-duplicate-member",
            "approve-checked-wrong-decimals",
            "approve-checked-two-members",
            "burn-by-delegate-over-delegated-amount",
            "burn-by-delegate",
            "burn-checked-by-delegate-wrong-decimals",
            "burn-checked-by-delegate-full-delegated-amount",
            "burn-by-former-delegate",
            "burn-one-member",
            "burn-member-and-nonmember",
            "burn-duplicate-member",
            "burn-two-members",
            "burn-checked-one-member",
            "burn-checked-wrong-decimals",
            "burn-checked-over-balance",
            "burn-checked-two-members",
            "freeze-two-members",
            "mint-checked-to-frozen",
            "burn-checked-while-frozen",
            "thaw-two-members",
            "mint-checked-other-two-members"]
        and [c.get("actual_ok") for c in cases] == [
            False, False, False, False, True, False,
            False, False, True, False, True, False,
            True, False, False, False, False, True,
            False, False, False, True, True, False,
            False, True, True]
        and [c.get("error_kind") for c in cases] == [
            "MissingRequiredSignature",
            "MissingRequiredSignature",
            "MissingRequiredSignature", "Custom", None,
            "MissingRequiredSignature",
            "MissingRequiredSignature", "Custom", None,
            "Custom", None, "Custom", None, "Custom",
            "MissingRequiredSignature",
            "MissingRequiredSignature",
            "MissingRequiredSignature", None,
            "MissingRequiredSignature", "Custom",
            "Custom", None, None, "Custom", "Custom",
            None, None]
        and [c.get("signers") for c in cases] == [
            ["member_a"], ["member_a", "mallory"],
            ["member_a"], ["member_a", "member_b"],
            ["member_a", "member_b"], ["member_a"],
            ["member_b"], ["member_b", "member_c"],
            ["member_a", "member_c"], ["delegate"],
            ["delegate"], ["delegate"], ["delegate"],
            ["delegate"], ["member_a"],
            ["member_a", "mallory"], ["member_c"],
            ["member_a", "member_b"], ["member_b"],
            ["member_b", "member_c"],
            ["member_a", "member_c"],
            ["member_b", "member_c"],
            ["member_a", "member_c"],
            ["member_a", "member_b"],
            ["member_a", "member_b"],
            ["member_b", "member_c"],
            ["member_b", "member_c"]]
        and all(c.get("state_match")
                and c.get("lamports_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and leg.get("multisig_bytes_match")
        and leg.get("mint_bytes_match")
        and leg.get("src_bytes_match")
        and leg.get("dst_bytes_match")
        and leg.get("minted_amount")
            == MULTISIG_CHECKED_BURN_MINTED_AMOUNT
        and leg.get("approved_amount")
            == MULTISIG_CHECKED_BURN_APPROVED_AMOUNT
        and leg.get("delegate_burn_amount")
            == MULTISIG_CHECKED_BURN_DELEGATE_BURN_AMOUNT
        and leg.get("delegate_burn_checked_amount")
            == MULTISIG_CHECKED_BURN_DELEGATE_BURN_CHECKED_AMOUNT
        and leg.get("owner_burn_amount")
            == MULTISIG_CHECKED_BURN_OWNER_BURN_AMOUNT
        and leg.get("owner_burn_checked_amount")
            == MULTISIG_CHECKED_BURN_OWNER_BURN_CHECKED_AMOUNT
        and leg.get("src_amount_before") == 0
        and leg.get("dst_amount_before")
            == MULTISIG_CHECKED_BURN_DST_AMOUNT_BEFORE
        and leg.get("supply_after") == supply
        and leg.get("src_amount_after") == src_after
        and leg.get("dst_amount_after")
            == MULTISIG_CHECKED_BURN_DST_AMOUNT_BEFORE
        and leg.get("delegate_after") is None
        and leg.get("delegated_amount_after") == 0
        and mint_decoded.get("supply") == supply
        and mint_decoded.get("mint_authority")
            == leg.get("multisig_account")
        and mint_decoded.get("freeze_authority")
            == leg.get("multisig_account")
        and (leg.get("src_decoded") or {}).get("amount")
            == src_after
        and (leg.get("src_decoded") or {}).get("owner")
            == leg.get("multisig_account")
        and (leg.get("src_decoded") or {}).get("delegate")
            is None
        and (leg.get("src_decoded") or {}).get(
            "delegated_amount") == 0
        and (leg.get("dst_decoded") or {}).get("amount")
            == MULTISIG_CHECKED_BURN_DST_AMOUNT_BEFORE)


def _multisig_delegate_burn_leg_ok(
        leg, token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Main-gate shape for a multisig delegate burn /
    replacement leg against one token program. Pure.
    The replaced single-key delegate's burn and
    transfer, the threshold and over-delegated
    refusals on Burn, the threshold and
    wrong-decimals refusals on BurnChecked, the
    frozen burn refusals, and the cleared multisig
    delegate's burn leave every watched account
    unchanged and state- and lamports-matched; the
    holder approves the first delegate, replaces it
    with the multisig, and re-approves the multisig
    after it clears, two distinct members burn both
    ways, and supply ends as source plus
    destination."""
    cases = leg.get("cases") or []
    mint_decoded = leg.get("mint_decoded") or {}
    src_after = (
        MULTISIG_DELEGATE_BURN_SRC_AMOUNT
        - MULTISIG_DELEGATE_BURN_FIRST_BURN_AMOUNT
        - MULTISIG_DELEGATE_BURN_APPROVED_AMOUNT
        - MULTISIG_DELEGATE_BURN_SECOND_APPROVED_AMOUNT)
    supply = (src_after
              + MULTISIG_DELEGATE_BURN_DST_AMOUNT_BEFORE)
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id") == token_program_id
        and leg.get("multisig_len") == MULTISIG_LEN
        and leg.get("multisig_m") == MULTISIG_M
        and leg.get("multisig_n") == 3
        and len(leg.get("members") or []) == 3
        and len(set(leg.get("members") or [])) == 3
        and leg.get("src_owner") == leg.get("holder_account")
        and leg.get("dst_owner") == leg.get("holder_account")
        and leg.get("holder_account")
            != leg.get("multisig_account")
        and leg.get("first_delegate_account")
            != leg.get("multisig_account")
        and leg.get("first_delegate_account")
            not in (leg.get("members") or [])
        and leg.get("multisig_delegate_account")
            == leg.get("multisig_account")
        and [c.get("label") for c in cases] == [
            "approve-first-delegate",
            "burn-by-first-delegate",
            "approve-multisig-delegate-replaces-first",
            "burn-by-former-first-delegate",
            "transfer-by-former-first-delegate",
            "burn-one-member",
            "burn-member-and-nonmember",
            "burn-duplicate-member",
            "burn-over-delegated-amount",
            "burn-two-members",
            "burn-checked-one-member",
            "burn-checked-wrong-decimals",
            "burn-checked-two-members",
            "freeze-by-holder",
            "burn-while-frozen",
            "burn-checked-while-frozen",
            "thaw-by-holder",
            "burn-full-delegated-amount-two-members",
            "burn-by-former-multisig-delegate",
            "approve-multisig-delegate-again",
            "burn-checked-full-delegated-amount-two-members"]
        and [c.get("actual_ok") for c in cases] == [
            True, True, True, False, False, False,
            False, False, False, True, False, False,
            True, True, False, False, True, True,
            False, True, True]
        and [c.get("error_kind") for c in cases] == [
            None, None, None, "Custom", "Custom",
            "MissingRequiredSignature",
            "MissingRequiredSignature",
            "MissingRequiredSignature", "Custom", None,
            "MissingRequiredSignature", "Custom", None,
            None, "Custom", "Custom", None, None,
            "Custom", None, None]
        and [c.get("signers") for c in cases] == [
            ["holder"], ["first_delegate"], ["holder"],
            ["first_delegate"], ["first_delegate"],
            ["member_a"], ["member_a", "mallory"],
            ["member_b"], ["member_a", "member_b"],
            ["member_a", "member_b"], ["member_c"],
            ["member_b", "member_c"],
            ["member_b", "member_c"], ["holder"],
            ["member_a", "member_c"],
            ["member_a", "member_b"], ["holder"],
            ["member_a", "member_c"],
            ["member_a", "member_b"], ["holder"],
            ["member_a", "member_b"]]
        and all(c.get("state_match")
                and c.get("lamports_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and leg.get("multisig_bytes_match")
        and leg.get("mint_bytes_match")
        and leg.get("src_bytes_match")
        and leg.get("dst_bytes_match")
        and leg.get("first_approved_amount")
            == MULTISIG_DELEGATE_BURN_FIRST_APPROVED_AMOUNT
        and leg.get("first_burn_amount")
            == MULTISIG_DELEGATE_BURN_FIRST_BURN_AMOUNT
        and leg.get("approved_amount")
            == MULTISIG_DELEGATE_BURN_APPROVED_AMOUNT
        and leg.get("burn_amount")
            == MULTISIG_DELEGATE_BURN_BURN_AMOUNT
        and leg.get("burn_checked_amount")
            == MULTISIG_DELEGATE_BURN_BURN_CHECKED_AMOUNT
        and leg.get("second_approved_amount")
            == MULTISIG_DELEGATE_BURN_SECOND_APPROVED_AMOUNT
        and leg.get("src_amount_before")
            == MULTISIG_DELEGATE_BURN_SRC_AMOUNT
        and leg.get("dst_amount_before")
            == MULTISIG_DELEGATE_BURN_DST_AMOUNT_BEFORE
        and leg.get("supply_after") == supply
        and leg.get("src_amount_after") == src_after
        and leg.get("dst_amount_after")
            == MULTISIG_DELEGATE_BURN_DST_AMOUNT_BEFORE
        and leg.get("delegate_after") is None
        and leg.get("delegated_amount_after") == 0
        and mint_decoded.get("supply") == supply
        and mint_decoded.get("mint_authority")
            == leg.get("holder_account")
        and mint_decoded.get("freeze_authority")
            == leg.get("holder_account")
        and (leg.get("src_decoded") or {}).get("amount")
            == src_after
        and (leg.get("src_decoded") or {}).get("owner")
            == leg.get("holder_account")
        and (leg.get("src_decoded") or {}).get("delegate")
            is None
        and (leg.get("src_decoded") or {}).get(
            "delegated_amount") == 0
        and (leg.get("dst_decoded") or {}).get("amount")
            == MULTISIG_DELEGATE_BURN_DST_AMOUNT_BEFORE)


def _multisig_native_leg_ok(
        leg, token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Main-gate shape for a multisig native leg
    against one token program. Pure. The labels and
    signers are the same for both pinned programs;
    the outcomes are not, and the gate states each
    program's own: SPL Token initializes the native
    source and destination, SyncNative credits the
    top-ups with no signer listed, plain Transfer
    needs two distinct members and the synced
    balance, and CloseAccount under two members
    closes the source with its balance in it, the
    rent destination receiving rent plus the balance
    above it; Token-2022 refuses native
    initialization with IncorrectProgramId and then
    every token instruction on the uninitialized
    accounts, while the lamport top-ups still land.
    SyncNative on the non-native account is refused
    by both, and every refusal leaves every watched
    account unchanged and state- and
    lamports-matched."""
    cases = leg.get("cases") or []
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    if is_2022:
        oks = [True, False, False, False, True, False,
               False, False, False, False, False, True,
               False, False, False]
        kinds = [None, "IncorrectProgramId",
                 "IncorrectProgramId", "Custom", None,
                 "UninitializedAccount",
                 "UninitializedAccount",
                 "UninitializedAccount",
                 "UninitializedAccount",
                 "UninitializedAccount",
                 "UninitializedAccount", None,
                 "UninitializedAccount",
                 "UninitializedAccount",
                 "UninitializedAccount"]
        src_amount_after = 0
        dst_amount_after = 0
        src_above_after = (MULTISIG_NATIVE_SRC_AMOUNT
                           + MULTISIG_NATIVE_SRC_TOPUP)
        dst_above_after = (
            MULTISIG_NATIVE_DST_AMOUNT_BEFORE
            + MULTISIG_NATIVE_DST_TOPUP)
        rent_destination_after = 0
    else:
        oks = [True, True, True, False, True, True,
               False, False, False, False, True, True,
               True, False, True]
        kinds = [None, None, None, "Custom", None, None,
                 "MissingRequiredSignature",
                 "MissingRequiredSignature",
                 "MissingRequiredSignature", "Custom",
                 None, None, None,
                 "MissingRequiredSignature", None]
        src_amount_after = (
            MULTISIG_NATIVE_SRC_AMOUNT
            + MULTISIG_NATIVE_SRC_TOPUP
            - MULTISIG_NATIVE_TRANSFER_AMOUNT)
        dst_amount_after = (
            MULTISIG_NATIVE_DST_AMOUNT_BEFORE
            + MULTISIG_NATIVE_TRANSFER_AMOUNT
            + MULTISIG_NATIVE_DST_TOPUP)
        src_above_after = src_amount_after
        dst_above_after = dst_amount_after
        rent_destination_after = (
            (leg.get("src_rent_lamports") or 0)
            + src_above_after)
    holder_after = (MULTISIG_NATIVE_HOLDER_LAMPORTS
                    - MULTISIG_NATIVE_SRC_TOPUP
                    - MULTISIG_NATIVE_DST_TOPUP)
    src_before_close = leg.get("src_decoded_before_close") \
        or {}
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id") == token_program_id
        and leg.get("native_mint") == NATIVE_MINT_ID
        and leg.get("multisig_len") == MULTISIG_LEN
        and leg.get("multisig_m") == MULTISIG_M
        and leg.get("multisig_n") == 3
        and len(leg.get("members") or []) == 3
        and len(set(leg.get("members") or [])) == 3
        and leg.get("src_owner") == leg.get("multisig_account")
        and leg.get("dst_owner") == leg.get("holder_account")
        and leg.get("dst_owner") != leg.get("multisig_account")
        and [c.get("label") for c in cases] == [
            "initialize-multisig",
            "initialize-src-native-owner-multisig",
            "initialize-dst-native-owner-holder",
            "sync-non-native-account",
            "topup-src-lamports-by-holder",
            "sync-src-without-member-signature",
            "transfer-plain-one-member",
            "transfer-plain-member-and-nonmember",
            "transfer-plain-duplicate-member",
            "transfer-plain-over-balance-two-members",
            "transfer-plain-two-members",
            "topup-dst-lamports-by-holder",
            "sync-dst-without-owner-signature",
            "close-one-member",
            "close-two-members-with-balance"]
        and [c.get("actual_ok") for c in cases] == oks
        and [c.get("error_kind") for c in cases] == kinds
        and [c.get("signers") for c in cases] == [
            [], [], [], [], ["holder"], [],
            ["member_a"], ["member_a", "mallory"],
            ["member_b"], ["member_a", "member_b"],
            ["member_b", "member_c"], ["holder"], [],
            ["member_a"], ["member_a", "member_c"]]
        and all(c.get("state_match")
                and c.get("lamports_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and leg.get("multisig_bytes_match")
        and leg.get("mint_bytes_match")
        and leg.get("src_bytes_match")
        and leg.get("dst_bytes_match")
        and leg.get("other_bytes_match")
        and leg.get("src_amount_before")
            == MULTISIG_NATIVE_SRC_AMOUNT
        and leg.get("dst_amount_before")
            == MULTISIG_NATIVE_DST_AMOUNT_BEFORE
        and leg.get("other_amount")
            == MULTISIG_NATIVE_OTHER_AMOUNT
        and leg.get("src_topup") == MULTISIG_NATIVE_SRC_TOPUP
        and leg.get("dst_topup") == MULTISIG_NATIVE_DST_TOPUP
        and leg.get("transfer_amount")
            == MULTISIG_NATIVE_TRANSFER_AMOUNT
        and leg.get("holder_lamports_before")
            == MULTISIG_NATIVE_HOLDER_LAMPORTS
        and leg.get("holder_lamports_after") == holder_after
        and leg.get("src_initialized_after")
            == (not is_2022)
        and leg.get("dst_initialized_after")
            == (not is_2022)
        and leg.get("src_amount_after") == src_amount_after
        and leg.get("dst_amount_after") == dst_amount_after
        and leg.get("src_lamports_above_rent_after")
            == src_above_after
        and leg.get("dst_lamports_above_rent_after")
            == dst_above_after
        and leg.get("src_closed") == (not is_2022)
        and leg.get("rent_destination_lamports_before") == 0
        and leg.get("rent_destination_lamports_after")
            == rent_destination_after
        and (leg.get("other_decoded") or {}).get("amount")
            == MULTISIG_NATIVE_OTHER_AMOUNT
        and (is_2022
             or (src_before_close.get("amount")
                 == src_amount_after
                 and src_before_close.get("owner")
                 == leg.get("multisig_account")
                 and src_before_close.get("mint")
                 == NATIVE_MINT_ID
                 and src_before_close.get("is_native_tag")
                 == 1
                 and src_before_close.get(
                     "is_native_reserve")
                 == leg.get("src_rent_lamports")
                 and (leg.get("dst_decoded") or {}).get(
                     "amount") == dst_amount_after
                 and (leg.get("dst_decoded") or {}).get(
                     "owner")
                 == leg.get("holder_account"))))


def _multisig_init_shapes_leg_ok(
        leg, token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Main-gate shape for a multisig initialization
    shapes leg against one token program. Pure. Both
    pinned programs agree on every outcome, so the
    gate states one outcome set for either, with the
    two error kinds that diverge stated per program
    (wrong-length and system-owned initialization):
    the legacy
    rent-sysvar form refuses a non-rent rent slot,
    initializes, moves only at two members, and
    refuses re-initialization; duplicate slots [a, a, b]
    initialize verbatim and count by slot, so a alone
    satisfies m=2, b alone does not, a alone falls
    short of m=3, and a plus b satisfies it; 1-of-1
    refuses a nonmember and moves under its member;
    3-of-3 refuses two and moves under three; zero
    and twelve members, a wrong-length account, and a
    system-owned account never initialize; 6-of-11 at
    the slot cap refuses five and moves under the
    other six. Every refusal leaves every watched
    account unchanged and state- and lamports-matched,
    and the decoded shapes carry the duplicate slots
    exactly as initialized."""
    cases = leg.get("cases") or []
    members = leg.get("members") or []
    shapes = leg.get("shapes_decoded") or {}
    duplicate = shapes.get("duplicate") or {}
    duplicate3 = shapes.get("duplicate3") or {}
    max_shape = shapes.get("max") or {}
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    wrong_length_kind = "InvalidArgument" if is_2022 \
        else "InvalidAccountData"
    system_owned_kind = "IncorrectProgramId" if is_2022 \
        else "ExternalAccountDataModified"
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id") == token_program_id
        and leg.get("rent_sysvar") == RENT_SYSVAR_ID
        and leg.get("multisig_len") == MULTISIG_LEN
        and leg.get("max_signers") == MULTISIG_MAX_SIGNERS
        and len(members) == 12
        and len(set(members)) == 12
        and leg.get("wrong_length")
            == MULTISIG_INIT_WRONG_LENGTH
        and [c.get("label") for c in cases] == [
            "initialize-legacy-wrong-rent-account",
            "initialize-legacy-rent-sysvar",
            "transfer-legacy-one-member",
            "transfer-legacy-two-members",
            "reinitialize-legacy-form",
            "initialize-duplicate-members",
            "transfer-duplicate-single-slot-member-alone",
            "transfer-duplicate-two-slot-member-alone",
            "initialize-duplicate-members-m3",
            "transfer-duplicate-m3-two-slot-member-alone",
            "transfer-duplicate-m3-two-distinct-keys",
            "initialize-single-member",
            "transfer-single-nonmember",
            "transfer-single-member",
            "initialize-full-threshold",
            "transfer-full-two-members",
            "transfer-full-three-members",
            "initialize-zero-members",
            "initialize-twelve-members",
            "initialize-twelve-members-legacy",
            "initialize-wrong-length-account",
            "initialize-system-owned-account",
            "initialize-max-members",
            "transfer-max-five-members",
            "transfer-max-six-members"]
        and [c.get("actual_ok") for c in cases] == [
            False, True, False, True, False,
            True, False, True, True, False,
            True, True, False, True, True,
            False, True, False, False, False,
            False, False, True, False, True]
        and [c.get("error_kind") for c in cases] == [
            "InvalidArgument", None,
            "MissingRequiredSignature", None, "Custom",
            None, "MissingRequiredSignature", None, None,
            "MissingRequiredSignature",
            None, None, "MissingRequiredSignature", None,
            None,
            "MissingRequiredSignature", None, "Custom",
            "Custom", "Custom",
            wrong_length_kind, system_owned_kind, None,
            "MissingRequiredSignature", None]
        and [c.get("signers") for c in cases] == [
            [], [], ["member_1"],
            ["member_1", "member_2"], [],
            [], ["member_2"], ["member_1"], [],
            ["member_1"],
            ["member_1", "member_2"], [], ["mallory"],
            ["member_1"], [],
            ["member_1", "member_2"],
            ["member_1", "member_2", "member_3"], [],
            [], [],
            [], [], [],
            [f"member_{i}" for i in range(1, 6)],
            [f"member_{i}" for i in range(6, 12)]]
        and all(c.get("state_match")
                and c.get("lamports_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and all((leg.get("bytes_match") or {}).values())
        and len(leg.get("bytes_match") or {}) == 17
        and leg.get("src_amounts_before")
            == MULTISIG_INIT_SRC_AMOUNTS
        and leg.get("transfer_amounts")
            == MULTISIG_INIT_TRANSFER_AMOUNTS
        and leg.get("src_amounts_after") == {
            shape: MULTISIG_INIT_SRC_AMOUNTS[shape]
            - MULTISIG_INIT_TRANSFER_AMOUNTS[shape]
            for shape in MULTISIG_INIT_SRC_AMOUNTS}
        and leg.get("dst_amount_before")
            == MULTISIG_INIT_DST_AMOUNT_BEFORE
        and leg.get("dst_amount_after")
            == MULTISIG_INIT_DST_AMOUNT_BEFORE
            + sum(MULTISIG_INIT_TRANSFER_AMOUNTS.values())
        and (shapes.get("legacy") or {}).get("m")
            == MULTISIG_M
        and (shapes.get("legacy") or {}).get("n") == 3
        and (shapes.get("legacy") or {}).get("members")
            == members[:3]
        and duplicate.get("m") == MULTISIG_M
        and duplicate.get("n") == 3
        and duplicate.get("members")
            == [members[0], members[0], members[1]]
        and duplicate3.get("m") == 3
        and duplicate3.get("n") == 3
        and duplicate3.get("members")
            == [members[0], members[0], members[1]]
        and (shapes.get("single") or {}).get("m") == 1
        and (shapes.get("single") or {}).get("n") == 1
        and (shapes.get("single") or {}).get("members")
            == members[:1]
        and (shapes.get("full") or {}).get("m") == 3
        and (shapes.get("full") or {}).get("n") == 3
        and (shapes.get("full") or {}).get("members")
            == members[:3]
        and max_shape.get("m") == MULTISIG_INIT_MAX_M
        and max_shape.get("n") == MULTISIG_MAX_SIGNERS
        and max_shape.get("members") == members[:11]
        and all((shapes.get(shape) or {}).get(
                "initialized")
                for shape in ("legacy", "duplicate",
                              "duplicate3", "single",
                              "full", "max"))
        and not (leg.get("rejected_decoded") or {}).get(
            "initialized")
        and not (leg.get("system_owned_decoded")
                 or {}).get("initialized")
        and (leg.get("dst_decoded") or {}).get("amount")
            == leg.get("dst_amount_after")
        and (leg.get("dst_decoded") or {}).get("owner")
            == leg.get("dst_owner"))


def _multisig_account_init_leg_ok(
        leg, token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Main-gate shape for a multisig account-init
    forms leg against one token program. Pure. The
    three initialization forms agree across programs;
    InitializeImmutableOwner diverges, so the gate
    states each program's own outcomes: under SPL
    Token the 165-byte request succeeds writing
    nothing (that case alone succeeds unchanged) and
    the 170-byte account never initializes, while
    under Token-2022 the 165-byte request is refused,
    the 170-byte account initializes with the
    ImmutableOwner tail, its owner cannot rotate under
    two members, and its funds move under two members.
    Either way the immutable165 owner rotates to the
    holder and moves under the holder alone, the late
    account cannot move before its multisig
    initializes and moves after, and the
    uninitialized-mint, wrong-length, and
    system-owned initializations never land. Every
    refusal leaves every watched account unchanged and
    state- and lamports-matched."""
    cases = leg.get("cases") or []
    members = leg.get("members") or []
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    mint_amounts = MULTISIG_ACCOUNT_INIT_MINT_AMOUNTS
    transfer_amounts = \
        MULTISIG_ACCOUNT_INIT_TRANSFER_AMOUNTS
    moved_shapes = ("legacy", "account2", "account3",
                    "immutable165", "late")
    dst_after = (
        MULTISIG_ACCOUNT_INIT_DST_AMOUNT_BEFORE
        + sum(transfer_amounts[shape]
              for shape in moved_shapes)
        + (transfer_amounts["immutable170"]
           if is_2022 else 0))
    supply_after = (
        MULTISIG_ACCOUNT_INIT_DST_AMOUNT_BEFORE
        + sum(mint_amounts[shape] for shape in moved_shapes)
        + (mint_amounts["immutable170"] if is_2022 else 0))
    src_after = {
        shape: mint_amounts[shape]
        - transfer_amounts[shape]
        for shape in moved_shapes}
    src_after["immutable170"] = (
        mint_amounts["immutable170"]
        - transfer_amounts["immutable170"]
        if is_2022 else 0)
    src_after["excess"] = 0
    imm165 = leg.get("immutable165_decoded") or {}
    imm170 = leg.get("immutable170_decoded") or {}
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id") == token_program_id
        and leg.get("rent_sysvar") == RENT_SYSVAR_ID
        and leg.get("multisig_len") == MULTISIG_LEN
        and len(members) == 3
        and len(set(members)) == 3
        and leg.get("immutable_len")
            == MULTISIG_ACCOUNT_INIT_IMMUTABLE_LEN
        and leg.get("wrong_length")
            == MULTISIG_ACCOUNT_INIT_WRONG_LENGTH
        and leg.get("excess_lamports")
            == MULTISIG_ACCOUNT_INIT_EXCESS_LAMPORTS
        and [c.get("label") for c in cases] == [
            "initialize-account-legacy-wrong-rent",
            "initialize-account-legacy",
            "reinitialize-account-legacy",
            "initialize-account2-wrong-rent",
            "initialize-account2",
            "initialize-account3",
            "mint-to-legacy",
            "mint-to-account2",
            "mint-to-account3",
            "transfer-legacy-one-member",
            "transfer-legacy-two-members",
            "transfer-account2-two-members",
            "transfer-account3-two-members",
            "initialize-immutable-owner-165",
            "initialize-account3-immutable-165",
            "mint-to-immutable-165",
            "set-owner-immutable-165-two-members",
            "transfer-immutable-165-new-owner",
            "initialize-immutable-owner-170",
            "initialize-account3-immutable-170",
            "mint-to-immutable-170",
            "set-owner-immutable-170-two-members",
            "transfer-immutable-170-two-members",
            "initialize-account-owner-uninitialized-multisig",
            "mint-to-late",
            "transfer-late-before-multisig-init",
            "initialize-multisig-late",
            "transfer-late-two-members",
            "initialize-account-uninitialized-mint",
            "initialize-account-wrong-length",
            "initialize-account-system-owned",
            "initialize-account-excess-lamports",
            "initialize-immutable-owner-after-init"]
        and [c.get("actual_ok") for c in cases] == [
            False, True, False, False, True,
            True, True, True, True, False,
            True, True, True, not is_2022, True,
            True, True, True, is_2022, is_2022,
            is_2022, False, is_2022, True, True,
            False, True, True, False, False,
            False, True, False]
        and [c.get("error_kind") for c in cases] == [
            "InvalidArgument", None, "Custom",
            "InvalidArgument", None,
            None, None, None, None,
            "MissingRequiredSignature",
            None, None, None,
            "InvalidAccountData" if is_2022 else None,
            None,
            None, None, None,
            None if is_2022 else "InvalidAccountData",
            None if is_2022 else "InvalidAccountData",
            None if is_2022 else "InvalidAccountData",
            "Custom" if is_2022 else "InvalidArgument",
            None if is_2022 else "InvalidAccountData",
            None, None,
            "UninitializedAccount", None, None,
            "Custom", "InvalidAccountData",
            "IncorrectProgramId" if is_2022
            else "ExternalAccountDataModified",
            None, "Custom"]
        and [c.get("signers") for c in cases] == [
            [], [], [], [], [],
            [], ["holder"], ["holder"], ["holder"],
            ["member_a"],
            ["member_a", "member_b"],
            ["member_b", "member_c"],
            ["member_a", "member_c"], [], [],
            ["holder"], ["member_a", "member_b"],
            ["holder"], [], [],
            ["holder"], ["member_a", "member_b"],
            ["member_a", "member_b"], [], ["holder"],
            ["member_a", "member_b"], [],
            ["member_a", "member_b"], [], [],
            [], [], []]
        and all(c.get("state_match")
                and c.get("lamports_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and [c.get("unchanged") for c in cases
             if c.get("label")
             == "initialize-immutable-owner-165"] == [True]
        and all((leg.get("bytes_match") or {}).values())
        and len(leg.get("bytes_match") or {}) == 15
        and leg.get("mint_amounts") == mint_amounts
        and leg.get("transfer_amounts") == transfer_amounts
        and leg.get("dst_amount_before")
            == MULTISIG_ACCOUNT_INIT_DST_AMOUNT_BEFORE
        and leg.get("dst_amount_after") == dst_after
        and leg.get("src_amounts_after") == src_after
        and leg.get("supply_after") == supply_after
        and (leg.get("multisig_decoded") or {}).get("m")
            == MULTISIG_M
        and (leg.get("multisig_decoded") or {}).get(
            "members") == members
        and (leg.get("late_multisig_decoded") or {}).get(
            "initialized")
        and (leg.get("late_multisig_decoded") or {}).get(
            "members") == members
        and (leg.get("dst_decoded") or {}).get("amount")
            == dst_after
        and (leg.get("dst_decoded") or {}).get("owner")
            == leg.get("dst_owner")
        and imm165.get("owner") == leg.get("dst_owner")
        and imm165.get("amount")
            == src_after["immutable165"]
        and leg.get("immutable170_tail_hex")
            == ("0207000000" if is_2022 else "0000000000")
        and imm170.get("amount")
            == src_after["immutable170"]
        and imm170.get("state") == (1 if is_2022 else 0)
        and (imm170.get("owner")
             == leg.get("multisig_account")
             if is_2022 else
             imm170.get("owner")
             == "11111111111111111111111111111111"))


def _multisig_mint_init_leg_ok(
        leg, token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Main-gate shape for a multisig mint-init forms
    leg against one token program. Pure. The two
    pinned programs agree on every outcome; only the
    system-owned refusal's error kind diverges, so
    the gate states it per program. Either way the
    legacy and InitializeMint2 forms initialize
    naming the multisig with no member signing, the
    no-freeze-authority mint cannot freeze at
    threshold, the decimals byte is stored at 0 and
    255 and checked live at 255, the late mint
    cannot mint or freeze before its multisig
    initializes and mints after, and the
    wrong-length and system-owned initializations
    never land. Every refusal leaves every watched
    account unchanged and state- and
    lamports-matched."""
    cases = leg.get("cases") or []
    members = leg.get("members") or []
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    mint_amounts = MULTISIG_MINT_INIT_MINT_AMOUNTS
    mints = leg.get("mints_decoded") or {}
    accts = leg.get("accts_decoded") or {}

    def mint_authority(shape):
        return (leg.get("late_multisig_account")
                if shape == "late"
                else leg.get("multisig_account"))

    def freeze_authority(shape):
        if shape in ("nofreeze", "excess"):
            return None
        return mint_authority(shape)

    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id") == token_program_id
        and leg.get("rent_sysvar") == RENT_SYSVAR_ID
        and leg.get("multisig_len") == MULTISIG_LEN
        and len(members) == 3
        and len(set(members)) == 3
        and leg.get("decimals")
            == MULTISIG_MINT_INIT_DECIMALS
        and leg.get("mint_amounts") == mint_amounts
        and leg.get("wrong_length")
            == MULTISIG_MINT_INIT_WRONG_LENGTH
        and leg.get("excess_lamports")
            == MULTISIG_MINT_INIT_EXCESS_LAMPORTS
        and [c.get("label") for c in cases] == [
            "initialize-mint-legacy-wrong-rent",
            "initialize-mint-legacy",
            "reinitialize-mint-legacy",
            "reinitialize-mint2-on-legacy",
            "initialize-account-legacy",
            "mint-legacy-one-member",
            "mint-legacy-two-members",
            "freeze-legacy-one-member",
            "freeze-legacy-two-members",
            "thaw-legacy-one-member",
            "thaw-legacy-two-members",
            "initialize-mint2",
            "initialize-account-mint2",
            "mint-mint2-two-members",
            "initialize-mint2-no-freeze-authority",
            "initialize-account-nofreeze",
            "mint-nofreeze-two-members",
            "freeze-nofreeze-two-members",
            "initialize-mint2-decimals-zero",
            "initialize-mint2-decimals-255",
            "initialize-account-dec255",
            "mint-checked-dec255-wrong-decimals",
            "mint-checked-dec255-two-members",
            "initialize-mint2-late-multisig-authority",
            "initialize-account-late",
            "mint-late-before-multisig-init",
            "freeze-late-before-multisig-init",
            "initialize-multisig-late",
            "mint-late-two-members",
            "initialize-mint-wrong-length",
            "initialize-mint-system-owned",
            "initialize-mint2-excess-lamports"]
        and [c.get("actual_ok") for c in cases] == [
            False, True, False, False, True,
            False, True, False, True, False,
            True, True, True, True, True,
            True, True, False, True, True,
            True, False, True, True, True,
            False, False, True, True, False,
            False, True]
        and [c.get("error_kind") for c in cases] == [
            "InvalidArgument", None, "Custom", "Custom",
            None, "MissingRequiredSignature", None,
            "MissingRequiredSignature", None,
            "MissingRequiredSignature", None, None,
            None, None, None,
            None, None, "Custom", None, None,
            None, "Custom", None, None, None,
            "UninitializedAccount",
            "UninitializedAccount", None, None,
            "InvalidAccountData",
            "IncorrectProgramId" if is_2022
            else "ExternalAccountDataModified",
            None]
        and [c.get("signers") for c in cases] == [
            [], [], [], [], [],
            ["member_a"], ["member_a", "member_b"],
            ["member_a"], ["member_b", "member_c"],
            ["member_a"], ["member_a", "member_c"],
            [], [], ["member_b", "member_c"], [],
            [], ["member_a", "member_b"],
            ["member_a", "member_b"], [], [],
            [], ["member_a", "member_b"],
            ["member_a", "member_c"], [], [],
            ["member_a", "member_b"],
            ["member_a", "member_b"], [],
            ["member_b", "member_c"], [], [],
            []]
        and all(c.get("state_match")
                and c.get("lamports_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and all(not c.get("unchanged") for c in cases
                if c.get("actual_ok"))
        and all((leg.get("bytes_match") or {}).values())
        and len(leg.get("bytes_match") or {}) == 16
        and leg.get("supplies_after") == mint_amounts
        and leg.get("acct_amounts_after") == mint_amounts
        and (leg.get("multisig_decoded") or {}).get("m")
            == MULTISIG_M
        and (leg.get("multisig_decoded") or {}).get(
            "members") == members
        and (leg.get("late_multisig_decoded") or {}).get(
            "initialized")
        and (leg.get("late_multisig_decoded") or {}).get(
            "members") == members
        and set(mints) == set(MULTISIG_MINT_INIT_DECIMALS)
        and all(
            (mints.get(shape) or {}).get("initialized")
            and (mints.get(shape) or {}).get("decimals")
                == decimals
            and (mints.get(shape) or {}).get("supply")
                == mint_amounts.get(shape, 0)
            and (mints.get(shape) or {}).get(
                "mint_authority") == mint_authority(shape)
            and (mints.get(shape) or {}).get(
                "freeze_authority")
                == freeze_authority(shape)
            for shape, decimals
            in MULTISIG_MINT_INIT_DECIMALS.items())
        and set(accts) == set(mint_amounts)
        and all(
            (accts.get(shape) or {}).get("amount") == amount
            and (accts.get(shape) or {}).get("state") == 1
            and (accts.get(shape) or {}).get("owner")
                == leg.get("holder")
            for shape, amount in mint_amounts.items()))



def _multisig_query_leg_ok(
        leg, token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Main-gate shape for a multisig query leg against
    one token program. Pure. The programs agree except
    on trailing instruction bytes (the SPL bytes answer,
    the Token-2022 bytes refuse) and the truncated
    amount's error kind, so the gate states those per
    program. Either way no query needs a member, the
    account size is 165 at every sampled decimals byte,
    both conversions are exact at the smallest unit,
    the minted amount, and the u64 maximum, the lenient
    string forms parse and the refused forms never do,
    and every case -- success and refusal alike --
    leaves every watched account unchanged and
    state- and lamports-matched, with the exact return
    bytes answering successes and nothing answering
    refusals."""
    cases = leg.get("cases") or []
    members = leg.get("members") or []
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    mints = leg.get("mints_decoded") or {}
    acct = leg.get("acct_decoded") or {}
    size = base64.b64encode(struct.pack(
        "<Q", MULTISIG_QUERY_ACCOUNT_SIZE)).decode()
    dec255_one = base64.b64encode(
        ("0." + "0" * 254 + "1").encode()).decode()

    def text(value):
        return base64.b64encode(value).decode()

    def u64(value):
        return base64.b64encode(
            struct.pack("<Q", value)).decode()

    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id") == token_program_id
        and leg.get("multisig_len") == MULTISIG_LEN
        and len(members) == 3
        and len(set(members)) == 3
        and leg.get("decimals") == MULTISIG_QUERY_DECIMALS
        and leg.get("minted_amount")
            == MULTISIG_QUERY_MINTED_AMOUNT
        and leg.get("account_size")
            == MULTISIG_QUERY_ACCOUNT_SIZE
        and [c.get("label") for c in cases] == [
            "get-account-data-size-dec6",
            "get-account-data-size-dec0",
            "get-account-data-size-dec255",
            "get-account-data-size-uninitialized-mint",
            "get-account-data-size-system-owned-mint",
            "get-account-data-size-account-as-mint",
            "get-account-data-size-multisig-as-mint",
            "get-account-data-size-no-accounts",
            "get-account-data-size-cross-program-mint",
            "get-account-data-size-trailing-byte",
            "get-account-data-size-mallory-signs",
            "amount-to-ui-amount-zero",
            "amount-to-ui-amount-one-unit",
            "amount-to-ui-amount-minted",
            "amount-to-ui-amount-whole",
            "amount-to-ui-amount-max-dec6",
            "amount-to-ui-amount-dec0",
            "amount-to-ui-amount-dec255-one-unit",
            "amount-to-ui-amount-uninitialized-mint",
            "amount-to-ui-amount-truncated",
            "amount-to-ui-amount-trailing-byte",
            "ui-amount-to-amount-zero",
            "ui-amount-to-amount-minted",
            "ui-amount-to-amount-one-unit",
            "ui-amount-to-amount-excess-precision",
            "ui-amount-to-amount-leading-plus",
            "ui-amount-to-amount-plus-only",
            "ui-amount-to-amount-leading-dot",
            "ui-amount-to-amount-trailing-dot",
            "ui-amount-to-amount-empty",
            "ui-amount-to-amount-negative",
            "ui-amount-to-amount-exponent",
            "ui-amount-to-amount-max",
            "ui-amount-to-amount-overflow",
            "ui-amount-to-amount-dec0-fraction",
            "ui-amount-to-amount-dec255-one-unit",
            "ui-amount-to-amount-dec255-whole",
            "ui-amount-to-amount-invalid-utf8",
            "ui-amount-to-amount-uninitialized-mint"]
        and [c.get("actual_ok") for c in cases] == [
            True, True, True, False, False,
            False, False, False, False, not is_2022,
            True, True, True, True, True,
            True, True, True, False, False,
            not is_2022, True, True, True, False,
            True, True, True, True, False,
            False, False, True, False, False,
            True, False, False, False]
        and [c.get("error_kind") for c in cases] == [
            None, None, None, "Custom",
            "IncorrectProgramId",
            "Custom", "Custom", "NotEnoughAccountKeys",
            "IncorrectProgramId",
            "InvalidAccountData" if is_2022 else None,
            None, None, None, None, None,
            None, None, None, "Custom",
            "InvalidInstructionData" if is_2022
            else "Custom",
            "InvalidInstructionData" if is_2022 else None,
            None, None, None, "InvalidArgument",
            None, None, None, None, "InvalidArgument",
            "InvalidArgument", "InvalidArgument", None,
            "InvalidArgument", "InvalidArgument", None,
            "InvalidArgument", "Custom", "Custom"]
        and [c.get("signers") for c in cases] == [
            [], [], [], [], [],
            [], [], [], [], [],
            ["mallory"], [], [], ["member_a"], [],
            [], [], [], [], [],
            [], [], [], [], [],
            [], [], [], [], [],
            [], [], [], [], [],
            [], [], [], []]
        and [c.get("return_data_base64") for c in cases] == [
            size, size, size, None, None,
            None, None, None, None,
            None if is_2022 else size,
            size, text(b"0"), text(b"0.000001"),
            text(b"1.234567"), text(b"1"),
            text(b"18446744073709.551615"), text(b"123"),
            dec255_one, None, None,
            None if is_2022 else text(b"0.000005"),
            u64(0), u64(MULTISIG_QUERY_MINTED_AMOUNT),
            u64(1), None, u64(1_000_000),
            u64(0), u64(500_000), u64(1_000_000), None,
            None, None, u64(2 ** 64 - 1), None, None,
            u64(1), None, None, None]
        and all(c.get("return_match") for c in cases)
        and all(c.get("return_program_id")
                == token_program_id
                for c in cases if c.get("actual_ok"))
        and all(c.get("state_match")
                and c.get("lamports_match") for c in cases)
        and all(c.get("unchanged") for c in cases)
        and all((leg.get("bytes_match") or {}).values())
        and len(leg.get("bytes_match") or {}) == 7
        and (leg.get("multisig_decoded") or {}).get("m")
            == MULTISIG_M
        and (leg.get("multisig_decoded") or {}).get(
            "members") == members
        and set(mints) == set(MULTISIG_QUERY_DECIMALS)
        and all(
            (mints.get(shape) or {}).get("initialized")
            and (mints.get(shape) or {}).get("decimals")
                == decimals
            and (mints.get(shape) or {}).get("supply")
                == (MULTISIG_QUERY_MINTED_AMOUNT
                    if shape == "dec6" else 0)
            and (mints.get(shape) or {}).get(
                "mint_authority")
                == leg.get("multisig_account")
            and (mints.get(shape) or {}).get(
                "freeze_authority")
                == leg.get("multisig_account")
            for shape, decimals
            in MULTISIG_QUERY_DECIMALS.items())
        and acct.get("amount")
            == MULTISIG_QUERY_MINTED_AMOUNT
        and acct.get("state") == 1
        and acct.get("owner") == leg.get("multisig_account"))


def _multisig_data_shapes_leg_ok(
        leg, token_program_id=behavior.TOKEN_PROGRAM_ID):
    """Main-gate shape for a multisig data-shapes leg
    against one token program. Pure. Both programs
    refuse empty data, unknown tags, and truncated
    fields with every watched account unchanged; they
    diverge on trailing bytes after exact data, which
    the SPL bytes ignore on every sampled instruction
    while the Token-2022 bytes refuse after the
    amount-carrying instructions yet ignore after the
    tag-only and authority ones, so the delegate
    follow-ups land on opposite sides and the final
    supply and balances differ, while both end with
    the mint authority cleared, the close account
    closed, and its rent moved."""
    cases = leg.get("cases") or []
    members = leg.get("members") or []
    is_2022 = token_program_id == \
        behavior.TOKEN_2022_PROGRAM_ID
    trail = not is_2022
    mint = leg.get("mint_decoded") or {}
    src = leg.get("src_decoded") or {}
    dst = leg.get("dst_decoded") or {}
    two = ["member_a", "member_b"]
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id") == token_program_id
        and leg.get("multisig_len") == MULTISIG_LEN
        and len(members) == 3
        and len(set(members)) == 3
        and leg.get("src_owner")
            == leg.get("multisig_account")
        and leg.get("src_amount_before")
            == MULTISIG_DATA_SHAPES_SRC_AMOUNT
        and leg.get("dst_amount_before")
            == MULTISIG_DATA_SHAPES_DST_AMOUNT_BEFORE
        and [c.get("label") for c in cases] == [
            "empty-data-transfer-checked",
            "unknown-tag-99-transfer-checked",
            "unknown-tag-255-transfer-checked",
            "transfer-checked-tag-only",
            "transfer-checked-truncated-amount",
            "transfer-checked-missing-decimals",
            "transfer-plain-truncated-amount",
            "mint-to-truncated-amount",
            "approve-truncated-amount",
            "approve-checked-missing-decimals",
            "burn-truncated-amount",
            "set-authority-truncated-new-authority",
            "set-authority-invalid-type",
            "set-authority-invalid-coption-tag",
            "freeze-empty-data",
            "revoke-empty-data",
            "close-empty-data",
            "transfer-checked-trailing-byte",
            "transfer-checked-trailing-32-bytes",
            "transfer-plain-trailing-byte",
            "mint-to-trailing-byte",
            "mint-to-checked-trailing-byte",
            "approve-trailing-byte",
            "approve-checked-trailing-byte",
            "delegate-transfer-after-trailing-approves",
            "revoke-trailing-byte",
            "delegate-transfer-after-trailing-revoke",
            "freeze-trailing-byte",
            "thaw-after-trailing-freeze",
            "burn-trailing-byte",
            "burn-checked-trailing-byte",
            "set-mint-authority-trailing-byte",
            "mint-by-former-multisig-after-trailing-rotation",
            "mint-by-new-authority-after-trailing-rotation",
            "clear-mint-authority-trailing-byte",
            "mint-after-trailing-clear",
            "close-trailing-byte",
            "close-after-trailing-close"]
        and [c.get("actual_ok") for c in cases] == [
            False, False, False, False, False,
            False, False, False, False, False,
            False, False, False, False, False,
            False, False, trail, trail, trail,
            trail, trail, trail, trail, trail,
            True, False, True, True, trail,
            trail, True, False, True, True,
            False, True, False]
        and [c.get("error_kind") for c in cases] == [
            "Custom", "Custom", "NotEnoughAccountKeys",
            "InvalidInstructionData" if is_2022
            else "Custom",
            "InvalidInstructionData" if is_2022
            else "Custom",
            "InvalidInstructionData" if is_2022
            else "Custom",
            "InvalidInstructionData" if is_2022
            else "Custom",
            "InvalidInstructionData" if is_2022
            else "Custom",
            "InvalidInstructionData" if is_2022
            else "Custom",
            "InvalidInstructionData" if is_2022
            else "Custom",
            "InvalidInstructionData" if is_2022
            else "Custom",
            "InvalidInstructionData" if is_2022
            else "Custom",
            "Custom",
            "InvalidInstructionData" if is_2022
            else "Custom",
            "Custom", "Custom", "Custom",
            "InvalidInstructionData" if is_2022 else None,
            "InvalidInstructionData" if is_2022 else None,
            "InvalidInstructionData" if is_2022 else None,
            "InvalidInstructionData" if is_2022 else None,
            "InvalidInstructionData" if is_2022 else None,
            "InvalidInstructionData" if is_2022 else None,
            "InvalidInstructionData" if is_2022 else None,
            "Custom" if is_2022 else None,
            None, "Custom", None, None,
            "InvalidInstructionData" if is_2022 else None,
            "InvalidInstructionData" if is_2022 else None,
            None, "Custom", None, None, "Custom", None,
            "IncorrectProgramId" if is_2022
            else "InvalidAccountData"]
        and [c.get("signers") for c in cases] == (
            [two] * 24 + [["delegate"], two, ["delegate"],
                          two, two, two, two, two, two,
                          ["new_authority"],
                          ["new_authority"],
                          ["new_authority"],
                          two, two])
        and all(c.get("state_match")
                and c.get("lamports_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and all((leg.get("bytes_match") or {}).values())
        and len(leg.get("bytes_match") or {}) == 6
        and (leg.get("multisig_decoded") or {}).get("m")
            == MULTISIG_M
        and (leg.get("multisig_decoded") or {}).get(
            "members") == members
        and leg.get("supply_after")
            == (1_000_229 if is_2022 else 1_001_229)
        and leg.get("src_amount_after")
            == (1_000_222 if is_2022 else 965_766)
        and leg.get("dst_amount_after")
            == (MULTISIG_DATA_SHAPES_DST_AMOUNT_BEFORE
                if is_2022 else 35_463)
        and leg.get("mint_authority_after") is None
        and leg.get("close_closed") is True
        and leg.get("rent_destination_lamports_delta")
            == leg.get("close_lamports_before_close") > 0
        and mint.get("supply") == leg.get("supply_after")
        and mint.get("mint_authority")
            == leg.get("mint_authority_after")
        and mint.get("freeze_authority")
            == leg.get("multisig_account")
        and src.get("amount") == leg.get("src_amount_after")
        and src.get("state") == 1
        and src.get("owner") == leg.get("multisig_account")
        and src.get("delegate") is None
        and src.get("delegated_amount") == 0
        and dst.get("amount") == leg.get("dst_amount_after")
        and dst.get("owner") == leg.get("dst_owner"))


def _multisig_extension_leg_ok(leg):
    """Main-gate shape for the Token-2022 extension
    multisig leg. Pure. The 314-byte mint names the
    2-of-3 multisig as fee config authority, withdraw
    authority, and permanent delegate; the capped and
    basis-point fees withhold in the destination, the
    withdraw and the permanent-delegate transfer/burn
    move only at threshold, and the extension-mint ATA
    ends holding its transfer minus its withheld fee,
    tails byte-exact."""
    cases = leg.get("cases") or []
    members = leg.get("members") or []
    mint = leg.get("mint_decoded") or {}
    src = leg.get("src_decoded") or {}
    dst = leg.get("dst_decoded") or {}
    fee_dst = leg.get("fee_dst_decoded") or {}
    ata = leg.get("ata_decoded") or {}
    missing = "MissingRequiredSignature"
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id")
            == behavior.TOKEN_2022_PROGRAM_ID
        and leg.get("multisig_len") == MULTISIG_LEN
        and len(members) == 3
        and len(set(members)) == 3
        and leg.get("mint_len") == EXT_MINT_LEN
        and leg.get("account_len") == EXT_ACCOUNT_LEN
        and leg.get("ata_len") == EXT_ATA_LEN
        and leg.get("fee_basis_points")
            == EXT_FEE_BASIS_POINTS
        and leg.get("fee_maximum") == EXT_FEE_MAXIMUM
        and [c.get("label") for c in cases] == [
            "reinitialize-transfer-fee-config",
            "reinitialize-permanent-delegate",
            "plain-transfer-fee-mint",
            "transfer-checked-capped-fee",
            "transfer-checked-bps-fee",
            "withdraw-one-member",
            "withdraw-duplicate-member",
            "withdraw-member-and-nonmember",
            "withdraw-wrong-authority",
            "withdraw-two-members",
            "permanent-delegate-transfer-one-member",
            "permanent-delegate-transfer-duplicate-member",
            "permanent-delegate-transfer-member-and-nonmember",
            "permanent-delegate-transfer-two-members",
            "permanent-delegate-burn-one-member",
            "permanent-delegate-burn-two-members",
            "create-ata-extension-mint",
            "transfer-checked-to-ata",
            "create-ata-extension-mint-again"]
        and [c.get("actual_ok") for c in cases] == [
            False, False, False, True, True,
            False, False, False, False, True,
            False, False, False, True, False,
            True, True, True, False]
        and [c.get("error_kind") for c in cases] == [
            "Custom", "Custom", "Custom", None, None,
            missing, missing, missing, "Custom", None,
            missing, missing, missing, None, missing,
            None, None, None, "IllegalOwner"]
        and [c.get("signers") for c in cases] == [
            [], [], ["holder"], ["holder"], ["holder"],
            ["member_a"], ["member_a"],
            ["member_a", "mallory"], ["mallory"],
            ["member_a", "member_b"], ["member_a"],
            ["member_a"], ["member_a", "mallory"],
            ["member_b", "member_c"], ["member_a"],
            ["member_a", "member_c"], [], ["holder"], []]
        and all(c.get("state_match")
                and c.get("lamports_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and all((leg.get("bytes_match") or {}).values())
        and len(leg.get("bytes_match") or {}) == 6
        and (leg.get("multisig_decoded") or {}).get("m")
            == MULTISIG_M
        and (leg.get("multisig_decoded") or {}).get(
            "members") == members
        and leg.get("src_amount_before") == EXT_SRC_AMOUNT
        and leg.get("dst_amount_before")
            == EXT_DST_AMOUNT_BEFORE
        and leg.get("supply_after") == 990_007
        and leg.get("src_amount_after") == 610_000
        and leg.get("dst_amount_after") == 332_257
        and leg.get("dst_withheld_after") == EXT_DELEGATE_FEE
        and leg.get("fee_dst_amount_after")
            == EXT_FIRST_FEE + EXT_SECOND_FEE
        and leg.get("ata_amount_after")
            == EXT_ATA_TRANSFER - EXT_ATA_FEE
        and leg.get("ata_withheld_after") == EXT_ATA_FEE
        and leg.get("ata_tail_hex")
            == leg.get("expected_ata_tail_hex")
        and mint.get("supply") == leg.get("supply_after")
        and mint.get("decimals") == behavior.DECIMALS
        and mint.get("freeze_authority") is None
        and src.get("amount") == leg.get("src_amount_after")
        and src.get("owner") == leg.get("src_owner")
        and dst.get("amount") == leg.get("dst_amount_after")
        and dst.get("owner") == leg.get("dst_owner")
        and fee_dst.get("amount")
            == leg.get("fee_dst_amount_after")
        and fee_dst.get("owner")
            == leg.get("multisig_account")
        and ata.get("amount") == leg.get("ata_amount_after")
        and ata.get("owner") == leg.get("ata_owner")
        and ata.get("mint") == leg.get("mint"))


def _multisig_default_state_leg_ok(leg):
    """Main-gate shape for the Token-2022 default-state
    multisig leg. Pure. The 319-byte mint starts with
    the 2-of-3 multisig as freeze, fee config, withdraw,
    and permanent delegate authority and a frozen
    default; new accounts start frozen and thaw only at
    threshold, the three extension authorities rotate
    only at threshold to three distinct new keys, the
    rotated permanent delegate moves funds the former
    multisig no longer can, and the default updates to
    initialized only at threshold, after which a new
    ATA starts initialized and accepts a transfer
    without a thaw."""
    cases = leg.get("cases") or []
    members = leg.get("members") or []
    mint = leg.get("mint_decoded") or {}
    src = leg.get("src_decoded") or {}
    dst = leg.get("dst_decoded") or {}
    ata = leg.get("ata_decoded") or {}
    late_ata = leg.get("late_ata_decoded") or {}
    rotated = [leg.get("config_authority_after"),
               leg.get("withdraw_authority_after"),
               leg.get("permanent_delegate_after")]
    missing = "MissingRequiredSignature"
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id")
            == behavior.TOKEN_2022_PROGRAM_ID
        and leg.get("multisig_len") == MULTISIG_LEN
        and len(members) == 3
        and len(set(members)) == 3
        and leg.get("mint_len") == DEFAULT_STATE_MINT_LEN
        and leg.get("account_len") == EXT_ACCOUNT_LEN
        and leg.get("ata_len") == EXT_ATA_LEN
        and leg.get("fee_basis_points")
            == EXT_FEE_BASIS_POINTS
        and leg.get("fee_maximum") == EXT_FEE_MAXIMUM
        and leg.get("freeze_authority")
            == leg.get("multisig_account")
        and len(set(rotated)) == 3
        and leg.get("multisig_account") not in rotated
        and not set(rotated) & set(members)
        and leg.get("default_state_before")
            == ACCOUNT_STATE_FROZEN
        and leg.get("default_state_after")
            == ACCOUNT_STATE_INITIALIZED
        and [c.get("label") for c in cases] == [
            "reinitialize-default-account-state",
            "mint-to-frozen-src",
            "thaw-src-one-member",
            "thaw-src-duplicate-member",
            "thaw-src-member-and-nonmember",
            "thaw-src-wrong-authority",
            "thaw-src-two-members",
            "mint-to-thawed-src",
            "transfer-to-frozen-dst",
            "thaw-dst-two-members",
            "transfer-checked-to-thawed-dst",
            "create-ata-default-frozen",
            "transfer-to-frozen-ata",
            "thaw-ata-two-members",
            "transfer-checked-to-thawed-ata",
            "rotate-fee-config-one-member",
            "rotate-fee-config-duplicate-member",
            "rotate-fee-config-member-and-nonmember",
            "rotate-fee-config-wrong-authority",
            "rotate-fee-config-two-members",
            "rotate-fee-config-by-former-multisig",
            "rotate-withdraw-one-member",
            "rotate-withdraw-two-members",
            "rotate-permanent-delegate-one-member",
            "rotate-permanent-delegate-duplicate-member",
            "rotate-permanent-delegate-member-and-nonmember",
            "rotate-permanent-delegate-wrong-authority",
            "rotate-permanent-delegate-two-members",
            "permanent-delegate-transfer-by-former-multisig",
            "permanent-delegate-transfer-by-new-delegate",
            "update-default-state-one-member",
            "update-default-state-duplicate-member",
            "update-default-state-member-and-nonmember",
            "update-default-state-wrong-authority",
            "update-default-state-two-members",
            "create-late-ata-default-initialized",
            "transfer-checked-to-late-ata"]
        and [c.get("actual_ok") for c in cases] == [
            False, False, False, False, False,
            False, True, True, False, True,
            True, True, False, True, True,
            False, False, False, False, True,
            False, False, True, False, False,
            False, False, True, False, True,
            False, False, False, False, True,
            True, True]
        and [c.get("error_kind") for c in cases] == [
            "Custom", "Custom", missing, missing, missing,
            "Custom", None, None, "Custom", None,
            None, None, "Custom", None, None,
            missing, missing, missing, "Custom", None,
            "Custom", missing, None, missing, missing,
            missing, "Custom", None, "Custom", None,
            missing, missing, missing, "Custom", None,
            None, None]
        and [c.get("signers") for c in cases] == [
            [], [], ["member_a"], ["member_a"],
            ["member_a", "mallory"], ["mallory"],
            ["member_a", "member_b"], [], ["holder"],
            ["member_b", "member_c"], ["holder"], [],
            ["holder"], ["member_a", "member_c"], ["holder"],
            ["member_a"], ["member_a"],
            ["member_a", "mallory"], ["mallory"],
            ["member_a", "member_b"],
            ["member_a", "member_b"], ["member_c"],
            ["member_b", "member_c"], ["member_a"],
            ["member_a"], ["member_a", "mallory"],
            ["mallory"], ["member_a", "member_c"],
            ["member_a", "member_b"],
            ["new_permanent_delegate"],
            ["member_a"], ["member_a"],
            ["member_a", "mallory"], ["mallory"],
            ["member_b", "member_c"], [], ["holder"]]
        and all(c.get("state_match")
                and c.get("lamports_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and all((leg.get("bytes_match") or {}).values())
        and len(leg.get("bytes_match") or {}) == 6
        and (leg.get("multisig_decoded") or {}).get("m")
            == MULTISIG_M
        and (leg.get("multisig_decoded") or {}).get(
            "members") == members
        and leg.get("supply_after") == 1_000_000
        and leg.get("src_amount_after") == 700_000
        and leg.get("src_state_after")
            == ACCOUNT_STATE_INITIALIZED
        and leg.get("dst_amount_after") == 244_750
        and leg.get("dst_withheld_after") == 5_250
        and leg.get("dst_state_after")
            == ACCOUNT_STATE_INITIALIZED
        and leg.get("ata_amount_after") == 39_000
        and leg.get("ata_withheld_after") == 1_000
        and leg.get("ata_state_after")
            == ACCOUNT_STATE_INITIALIZED
        and leg.get("late_ata_amount_after") == 9_750
        and leg.get("late_ata_withheld_after") == 250
        and leg.get("late_ata_state_after")
            == ACCOUNT_STATE_INITIALIZED
        and leg.get("mint_tail_hex")
            == leg.get("expected_mint_tail_hex")
        and mint.get("supply") == leg.get("supply_after")
        and mint.get("decimals") == behavior.DECIMALS
        and mint.get("freeze_authority")
            == leg.get("multisig_account")
        and src.get("amount") == leg.get("src_amount_after")
        and src.get("owner") == leg.get("src_owner")
        and src.get("state") == ACCOUNT_STATE_INITIALIZED
        and dst.get("amount") == leg.get("dst_amount_after")
        and dst.get("owner") == leg.get("dst_owner")
        and dst.get("state") == ACCOUNT_STATE_INITIALIZED
        and ata.get("amount") == leg.get("ata_amount_after")
        and ata.get("owner") == leg.get("ata_owner")
        and ata.get("mint") == leg.get("mint")
        and ata.get("state") == ACCOUNT_STATE_INITIALIZED
        and late_ata.get("amount")
            == leg.get("late_ata_amount_after")
        and late_ata.get("owner")
            == leg.get("late_ata_owner")
        and late_ata.get("mint") == leg.get("mint")
        and late_ata.get("state")
            == ACCOUNT_STATE_INITIALIZED)


def _multisig_nontransferable_interest_leg_ok(leg):
    """Main-gate shape for the Token-2022
    non-transferable/interest-bearing multisig leg.
    Pure. The 226-byte mint carries both extensions
    with the 2-of-3 multisig as rate authority;
    transfers, a delegate transfer, and owner
    reassignment are refused while minting, burning,
    and revoking work; UpdateRate and the type-7
    rotation move only at threshold, the former
    multisig is refused, the new key updates and then
    clears the authority, and the rate is locked
    after. Interest timestamps are monotonic and the
    first update's pre-update average stays the
    initial rate exactly; the final average is the
    time-weighted fold of the initial and updated
    rates, so it lies between them."""
    cases = leg.get("cases") or []
    members = leg.get("members") or []
    mint = leg.get("mint_decoded") or {}
    interest = leg.get("interest_decoded") or {}
    src = leg.get("src_decoded") or {}
    dst = leg.get("dst_decoded") or {}
    ata = leg.get("ata_decoded") or {}
    missing = "MissingRequiredSignature"
    init_ts = leg.get("initialization_timestamp")
    first_ts = leg.get(
        "last_update_timestamp_after_first_update")
    last_ts = leg.get("last_update_timestamp_after")
    pre_after = leg.get("pre_update_average_rate_after")
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id")
            == behavior.TOKEN_2022_PROGRAM_ID
        and leg.get("multisig_len") == MULTISIG_LEN
        and len(members) == 3
        and len(set(members)) == 3
        and leg.get("mint_len") == NTI_MINT_LEN
        and leg.get("account_len") == NTI_ACCOUNT_LEN
        and leg.get("ata_len") == NTI_ATA_LEN
        and leg.get("initial_rate") == NTI_INITIAL_RATE
        and leg.get("updated_rate") == NTI_UPDATED_RATE
        and leg.get("final_rate") == NTI_FINAL_RATE
        and leg.get("rate_authority_after") is None
        and leg.get("new_rate_authority")
            not in (None, leg.get("multisig_account"))
        and leg.get("new_rate_authority") not in members
        and isinstance(init_ts, int)
        and isinstance(first_ts, int)
        and isinstance(last_ts, int)
        and init_ts <= first_ts <= last_ts
        and leg.get("pre_update_average_rate_after_first_update")
            == NTI_INITIAL_RATE
        and isinstance(pre_after, int)
        and NTI_INITIAL_RATE <= pre_after <= NTI_UPDATED_RATE
        and [c.get("label") for c in cases] == [
            "reinitialize-non-transferable",
            "reinitialize-interest-bearing",
            "plain-transfer-non-transferable",
            "transfer-checked-non-transferable",
            "approve-checked-delegate",
            "delegate-transfer-checked-non-transferable",
            "revoke-delegate",
            "set-authority-account-owner-immutable",
            "mint-to-dst",
            "burn-src",
            "burn-checked-dst",
            "create-ata-non-transferable",
            "mint-to-ata",
            "transfer-checked-to-ata",
            "create-ata-non-transferable-again",
            "update-rate-one-member",
            "update-rate-duplicate-member",
            "update-rate-member-and-nonmember",
            "update-rate-wrong-authority",
            "update-rate-two-members",
            "rotate-rate-authority-one-member",
            "rotate-rate-authority-duplicate-member",
            "rotate-rate-authority-member-and-nonmember",
            "rotate-rate-authority-wrong-authority",
            "rotate-rate-authority-two-members",
            "update-rate-by-former-multisig",
            "update-rate-by-new-authority",
            "clear-rate-authority",
            "update-rate-after-clear",
            "rotate-rate-authority-after-clear"]
        and [c.get("actual_ok") for c in cases] == [
            False, False, False, False, True,
            False, True, False, True, True,
            True, True, True, False, False,
            False, False, False, False, True,
            False, False, False, False, True,
            False, True, True, False, False]
        and [c.get("error_kind") for c in cases] == [
            "Custom", "Custom", "Custom", "Custom", None,
            "Custom", None, "Custom", None, None,
            None, None, None, "Custom", "IllegalOwner",
            missing, missing, missing, "Custom", None,
            missing, missing, missing, "Custom", None,
            "Custom", None, None, "Custom", "Custom"]
        and [c.get("signers") for c in cases] == [
            [], [], ["holder"], ["holder"], ["holder"],
            ["mallory"], ["holder"], ["holder"], [],
            ["holder"], ["dst_owner"], [], [],
            ["holder"], [], ["member_a"], ["member_a"],
            ["member_a", "mallory"], ["mallory"],
            ["member_a", "member_b"], ["member_c"],
            ["member_c"], ["member_c", "mallory"],
            ["mallory"], ["member_b", "member_c"],
            ["member_a", "member_b"],
            ["new_rate_authority"], ["new_rate_authority"],
            ["new_rate_authority"], ["new_rate_authority"]]
        and all(c.get("state_match")
                and c.get("lamports_match")
                and c.get("interest_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and all((leg.get("bytes_match") or {}).values())
        and len(leg.get("bytes_match") or {}) == 5
        and (leg.get("multisig_decoded") or {}).get("m")
            == MULTISIG_M
        and (leg.get("multisig_decoded") or {}).get(
            "members") == members
        and leg.get("src_amount_before") == NTI_SRC_AMOUNT
        and leg.get("dst_amount_before")
            == NTI_DST_AMOUNT_BEFORE
        and leg.get("supply_after") == 1_130_000
        and leg.get("src_amount_after") == 990_000
        and leg.get("dst_amount_after") == 100_000
        and leg.get("ata_amount_after") == NTI_MINT_TO_ATA
        and leg.get("mint_tail_hex")
            == leg.get("expected_mint_tail_hex")
        and leg.get("src_tail_hex")
            == leg.get("expected_src_tail_hex")
        and leg.get("ata_tail_hex")
            == leg.get("expected_ata_tail_hex")
        and mint.get("supply") == leg.get("supply_after")
        and mint.get("decimals") == behavior.DECIMALS
        and mint.get("freeze_authority") is None
        and interest.get("rate_authority") is None
        and interest.get("initialization_timestamp")
            == init_ts
        and interest.get("last_update_timestamp") == last_ts
        and interest.get("pre_update_average_rate")
            == pre_after
        and interest.get("current_rate") == NTI_FINAL_RATE
        and src.get("amount") == leg.get("src_amount_after")
        and src.get("owner") == leg.get("src_owner")
        and src.get("delegate") is None
        and dst.get("amount") == leg.get("dst_amount_after")
        and dst.get("owner") == leg.get("dst_owner")
        and ata.get("amount") == leg.get("ata_amount_after")
        and ata.get("owner") == leg.get("ata_owner")
        and ata.get("mint") == leg.get("mint"))


def _multisig_metadata_pointer_leg_ok(leg):
    """Main-gate shape for the Token-2022
    metadata-pointer multisig leg. Pure. The mint
    starts at 234 bytes with the 2-of-3 multisig as
    pointer authority aiming at itself, grows to the
    modeled maximum as TokenMetadata fields lengthen,
    and ends at 369 bytes with the pointer authority
    cleared, the pointer back on the mint, and the
    metadata update authority the multisig -- which
    two members beside the unsigned multisig account
    cannot exercise, on either update field or update
    authority."""
    cases = leg.get("cases") or []
    members = leg.get("members") or []
    mint = leg.get("mint_decoded") or {}
    meta = leg.get("metadata_decoded") or {}
    missing = "MissingRequiredSignature"
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id")
            == behavior.TOKEN_2022_PROGRAM_ID
        and leg.get("multisig_len") == MULTISIG_LEN
        and len(members) == 3
        and len(set(members)) == 3
        and leg.get("mint_len_before_metadata")
            == MP_MINT_LEN_BEFORE_METADATA
        and leg.get("mint_len_max") == 402
        and leg.get("mint_len_after") == 369
        and isinstance(leg.get("mint_lamports"), int)
        and leg.get("mint_lamports") > 0
        and leg.get("pointer_authority_after") is None
        and leg.get("metadata_address_after")
            == leg.get("mint")
        and leg.get("metadata_update_authority_after")
            == leg.get("multisig_account")
        and leg.get("name_after") == MP_NAME_AFTER
        and leg.get("symbol_after") == MP_SYMBOL_FINAL
        and leg.get("uri_after") == MP_URI_AFTER
        and leg.get("additional_after") == []
        and leg.get("external_address")
            not in (None, leg.get("mint"),
                    leg.get("multisig_account"))
        and [c.get("label") for c in cases] == [
            "reinitialize-metadata-pointer",
            "initialize-token-metadata-unsigned-mint-authority",
            "initialize-token-metadata-wrong-mint-authority",
            "initialize-token-metadata",
            "reinitialize-token-metadata",
            "update-field-name-unsigned-authority",
            "update-field-name-wrong-authority",
            "update-field-name",
            "update-field-symbol",
            "update-field-uri",
            "update-field-custom-key",
            "update-field-custom-key-again",
            "remove-key-missing",
            "remove-key",
            "remove-key-idempotent",
            "update-pointer-one-member",
            "update-pointer-duplicate-member",
            "update-pointer-member-and-nonmember",
            "update-pointer-wrong-authority",
            "update-pointer-two-members",
            "update-pointer-clear-address-two-members",
            "update-pointer-restore-mint-two-members",
            "rotate-pointer-authority-one-member",
            "rotate-pointer-authority-duplicate-member",
            "rotate-pointer-authority-member-and-nonmember",
            "rotate-pointer-authority-wrong-authority",
            "rotate-pointer-authority-two-members",
            "update-pointer-by-former-multisig",
            "update-pointer-by-new-authority",
            "update-pointer-back-by-new-authority",
            "clear-pointer-authority",
            "update-pointer-after-clear",
            "rotate-pointer-authority-after-clear",
            "update-metadata-authority-unsigned",
            "update-metadata-authority-wrong-authority",
            "update-metadata-authority-to-new-key",
            "update-field-by-former-authority",
            "update-field-symbol-by-new-authority",
            "update-metadata-authority-to-multisig",
            "update-field-by-multisig-two-members",
            "update-metadata-authority-by-multisig-two-members",
            "update-field-by-former-new-authority"]
        and [c.get("actual_ok") for c in cases] == [
            False, False, False, True, False, False, False,
            True, True, True, True, True, False, True, True,
            False, False, False, False, True, True, True,
            False, False, False, False, True, False, True,
            True, True, False, False, False, False, True,
            False, True, True, False, False, False]
        and [c.get("error_kind") for c in cases] == [
            "Custom", missing, "Custom", None, "Custom",
            missing, "Custom", None, None, None, None, None,
            "Custom", None, None, missing, missing, missing,
            "Custom", None, None, None, missing, missing,
            missing, "Custom", None, "Custom", None, None,
            None, "Custom", "Custom", missing, "Custom",
            None, "Custom", None, None, missing, missing,
            "Custom"]
        and [c.get("signers") for c in cases] == [
            [], [], ["mallory"], [], [], [], ["mallory"],
            ["holder"], ["holder"], ["holder"], ["holder"],
            ["holder"], ["holder"], ["holder"], ["holder"],
            ["member_a"], ["member_a"],
            ["member_a", "mallory"], ["mallory"],
            ["member_a", "member_b"],
            ["member_b", "member_c"],
            ["member_a", "member_c"], ["member_c"],
            ["member_c"], ["member_c", "mallory"],
            ["mallory"], ["member_b", "member_c"],
            ["member_a", "member_b"],
            ["new_pointer_authority"],
            ["new_pointer_authority"],
            ["new_pointer_authority"],
            ["new_pointer_authority"],
            ["new_pointer_authority"], [], ["mallory"],
            ["holder"], ["holder"],
            ["new_metadata_authority"],
            ["new_metadata_authority"],
            ["member_a", "member_b"],
            ["member_a", "member_b"],
            ["new_metadata_authority"]]
        and [c.get("mint_len") for c in cases] == [
            234, 234, 234, 364, 364, 364, 364, 370, 371,
            369, 402, 395, 395, 369, 369, 369, 369, 369,
            369, 369, 369, 369, 369, 369, 369, 369, 369,
            369, 369, 369, 369, 369, 369, 369, 369, 369,
            369, 369, 369, 369, 369, 369]
        and all(c.get("state_match")
                and c.get("lamports_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and all((leg.get("bytes_match") or {}).values())
        and len(leg.get("bytes_match") or {}) == 3
        and (leg.get("multisig_decoded") or {}).get("m")
            == MULTISIG_M
        and (leg.get("multisig_decoded") or {}).get(
            "members") == members
        and mint.get("supply") == 0
        and mint.get("decimals") == behavior.DECIMALS
        and mint.get("freeze_authority") is None
        and meta.get("pointer_authority") is None
        and meta.get("metadata_address") == leg.get("mint")
        and meta.get("update_authority")
            == leg.get("multisig_account")
        and meta.get("mint") == leg.get("mint")
        and meta.get("name") == MP_NAME_AFTER
        and meta.get("symbol") == MP_SYMBOL_FINAL
        and meta.get("uri") == MP_URI_AFTER
        and meta.get("additional") == [])


def _multisig_group_member_leg_ok(leg):
    """Main-gate shape for the Token-2022 group/member
    multisig leg. Pure. The group mint grows 234 to 318
    bytes when TokenGroup lands and each initialized
    member mint 234 to 310 when its TokenGroupMember
    lands; the third member mint stays 234. The group
    ends size 2 of max_size 3 with the multisig as its
    update authority -- which two members beside the
    unsigned multisig account cannot exercise, on
    initializing a member, updating max_size, or
    rotating the authority -- both exercised pointer
    authorities cleared, and each pointer back on its
    own mint. Member numbers are 1 and 2, in
    initialization order."""
    cases = leg.get("cases") or []
    members = leg.get("members") or []
    group = leg.get("group_decoded") or {}
    member = leg.get("member_decoded") or {}
    member2 = leg.get("member2_decoded") or {}
    member3 = leg.get("member3_decoded") or {}
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id")
            == behavior.TOKEN_2022_PROGRAM_ID
        and leg.get("multisig_len") == MULTISIG_LEN
        and len(members) == 3
        and len(set(members)) == 3
        and leg.get("mint_len_before_group")
            == GM_MINT_LEN_BEFORE_GROUP
        and leg.get("group_mint_len_after")
            == GM_GROUP_MINT_LEN_AFTER
        and leg.get("member_mint_len_after")
            == GM_MEMBER_MINT_LEN_AFTER
        and leg.get("member2_mint_len_after")
            == GM_MEMBER_MINT_LEN_AFTER
        and leg.get("member3_mint_len_after")
            == GM_MINT_LEN_BEFORE_GROUP
        and isinstance(leg.get("group_mint_lamports"), int)
        and leg.get("group_mint_lamports") > 0
        and isinstance(leg.get("member_mint_lamports"), int)
        and leg.get("member_mint_lamports") > 0
        and leg.get("group_pointer_authority_after") is None
        and leg.get("group_address_after")
            == leg.get("group_mint")
        and leg.get("group_update_authority_after")
            == leg.get("multisig_account")
        and leg.get("group_size_after") == 2
        and leg.get("group_max_size_after")
            == GM_MAX_SIZE_FINAL
        and leg.get("member_pointer_authority_after")
            is None
        and leg.get("member_address_after")
            == leg.get("member_mint")
        and leg.get("member_number_after") == 1
        and leg.get("member2_pointer_authority_after")
            == leg.get("multisig_account")
        and leg.get("member2_address_after")
            == leg.get("member2_mint")
        and leg.get("member2_number_after") == 2
        and leg.get("member3_pointer_authority_after")
            == leg.get("multisig_account")
        and leg.get("member3_address_after")
            == leg.get("member3_mint")
        and leg.get("member3_number_after") is None
        and leg.get("external_address")
            not in (None, leg.get("group_mint"),
                    leg.get("member_mint"),
                    leg.get("member2_mint"),
                    leg.get("member3_mint"),
                    leg.get("multisig_account"))
        and [c.get("label") for c in cases] == ['reinitialize-group-pointer',
            'reinitialize-group-member-pointer',
            'initialize-group-unsigned-mint-authority',
            'initialize-group-wrong-mint-authority',
            'initialize-group',
            'reinitialize-group',
            'initialize-member-unsigned-group-authority',
            'initialize-member-wrong-group-authority',
            'initialize-member',
            'reinitialize-member',
            'initialize-member2-at-cap',
            'update-max-size-unsigned-authority',
            'update-max-size-wrong-authority',
            'update-max-size-below-size',
            'update-max-size',
            'initialize-member2',
            'rotate-group-authority-unsigned',
            'rotate-group-authority-wrong-authority',
            'rotate-group-authority',
            'update-max-size-by-former-authority',
            'update-max-size-by-new-authority',
            'rotate-group-authority-back-by-new-authority',
            'rotate-group-authority-to-multisig',
            'update-max-size-by-multisig-one-member',
            'update-max-size-by-multisig-duplicate-member',
            'update-max-size-by-multisig-member-and-nonmember',
            'update-max-size-by-multisig-two-members',
            'rotate-group-authority-by-multisig-two-members',
            'initialize-member3-by-multisig-one-member',
            'initialize-member3-by-multisig-duplicate-member',
            'initialize-member3-by-multisig-member-and-nonmember',
            'initialize-member3-by-multisig-two-members',
            'update-group-pointer-one-member',
            'update-group-pointer-duplicate-member',
            'update-group-pointer-member-and-nonmember',
            'update-group-pointer-wrong-authority',
            'update-group-pointer-two-members',
            'update-group-pointer-back-two-members',
            'rotate-group-pointer-authority-one-member',
            'rotate-group-pointer-authority-duplicate-member',
            'rotate-group-pointer-authority-member-and-nonmember',
            'rotate-group-pointer-authority-wrong-authority',
            'rotate-group-pointer-authority-two-members',
            'update-group-pointer-by-former-multisig',
            'update-group-pointer-by-new-authority',
            'update-group-pointer-back-by-new-authority',
            'clear-group-pointer-authority',
            'update-group-pointer-after-clear',
            'update-member-pointer-one-member',
            'update-member-pointer-two-members',
            'update-member-pointer-back-two-members',
            'rotate-member-pointer-authority-two-members',
            'update-member-pointer-by-former-multisig',
            'clear-member-pointer-authority',
            'update-member-pointer-after-clear',
            'update-max-size-by-former-holder']
        and [c.get("actual_ok") for c in cases] == [False,
            False,
            False,
            False,
            True,
            False,
            False,
            False,
            True,
            False,
            False,
            False,
            False,
            False,
            True,
            True,
            False,
            False,
            True,
            False,
            True,
            True,
            True,
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            True,
            True,
            False,
            False,
            False,
            False,
            True,
            False,
            True,
            True,
            True,
            False,
            False,
            True,
            True,
            True,
            False,
            True,
            False,
            False]
        and [c.get("error_kind") for c in cases]
            == ['Custom',
            'Custom',
            'MissingRequiredSignature',
            'Custom',
            None,
            'Custom',
            'MissingRequiredSignature',
            'Custom',
            None,
            'Custom',
            'Custom',
            'MissingRequiredSignature',
            'Custom',
            'Custom',
            None,
            None,
            'MissingRequiredSignature',
            'Custom',
            None,
            'Custom',
            None,
            None,
            None,
            'MissingRequiredSignature',
            'MissingRequiredSignature',
            'MissingRequiredSignature',
            'MissingRequiredSignature',
            'MissingRequiredSignature',
            'MissingRequiredSignature',
            'MissingRequiredSignature',
            'MissingRequiredSignature',
            'MissingRequiredSignature',
            'MissingRequiredSignature',
            'MissingRequiredSignature',
            'MissingRequiredSignature',
            'Custom',
            None,
            None,
            'MissingRequiredSignature',
            'MissingRequiredSignature',
            'MissingRequiredSignature',
            'Custom',
            None,
            'Custom',
            None,
            None,
            None,
            'Custom',
            'MissingRequiredSignature',
            None,
            None,
            None,
            'Custom',
            None,
            'Custom',
            'Custom']
        and [c.get("signers") for c in cases]
            == [[],
            [],
            [],
            ['mallory'],
            [],
            [],
            [],
            ['mallory'],
            ['holder'],
            ['holder'],
            ['holder'],
            [],
            ['mallory'],
            ['holder'],
            ['holder'],
            ['holder'],
            [],
            ['mallory'],
            ['holder'],
            ['holder'],
            ['new_group_authority'],
            ['new_group_authority'],
            ['holder'],
            ['member_a'],
            ['member_a'],
            ['member_a', 'mallory'],
            ['member_a', 'member_b'],
            ['member_a', 'member_b'],
            ['member_a'],
            ['member_a'],
            ['member_a', 'mallory'],
            ['member_a', 'member_b'],
            ['member_a'],
            ['member_a'],
            ['member_a', 'mallory'],
            ['mallory'],
            ['member_a', 'member_b'],
            ['member_b', 'member_c'],
            ['member_c'],
            ['member_c'],
            ['member_c', 'mallory'],
            ['mallory'],
            ['member_b', 'member_c'],
            ['member_a', 'member_b'],
            ['new_pointer_authority'],
            ['new_pointer_authority'],
            ['new_pointer_authority'],
            ['new_pointer_authority'],
            ['member_a'],
            ['member_a', 'member_b'],
            ['member_a', 'member_c'],
            ['member_b', 'member_c'],
            ['member_a', 'member_b'],
            ['new_pointer_authority'],
            ['new_pointer_authority'],
            ['holder']]
        and [c.get("group_mint_len") for c in cases]
            == [234,
            234,
            234,
            234,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318,
            318]
        and [c.get("member_mint_len") for c in cases]
            == [234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310]
        and [c.get("member2_mint_len") for c in cases]
            == [234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310,
            310]
        and [c.get("member3_mint_len") for c in cases]
            == [234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234,
            234]
        and all(c.get("state_match")
                and c.get("lamports_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and all((leg.get("bytes_match") or {}).values())
        and len(leg.get("bytes_match") or {}) == 6
        and (leg.get("multisig_decoded") or {}).get("m")
            == MULTISIG_M
        and (leg.get("multisig_decoded") or {}).get(
            "members") == members
        and (leg.get("group_mint_decoded") or {}).get(
            "supply") == 0
        and (leg.get("group_mint_decoded") or {}).get(
            "decimals") == behavior.DECIMALS
        and (leg.get("group_mint_decoded") or {}).get(
            "freeze_authority") is None
        and group.get("pointer_authority") is None
        and group.get("group_address")
            == leg.get("group_mint")
        and group.get("update_authority")
            == leg.get("multisig_account")
        and group.get("mint") == leg.get("group_mint")
        and group.get("size") == 2
        and group.get("max_size") == GM_MAX_SIZE_FINAL
        and member.get("pointer_authority") is None
        and member.get("member_address")
            == leg.get("member_mint")
        and member.get("mint") == leg.get("member_mint")
        and member.get("group") == leg.get("group_mint")
        and member.get("member_number") == 1
        and member2.get("pointer_authority")
            == leg.get("multisig_account")
        and member2.get("member_address")
            == leg.get("member2_mint")
        and member2.get("mint") == leg.get("member2_mint")
        and member2.get("group") == leg.get("group_mint")
        and member2.get("member_number") == 2
        and member3.get("pointer_authority")
            == leg.get("multisig_account")
        and member3.get("member_address")
            == leg.get("member3_mint")
        and member3.get("mint") is None
        and member3.get("group") is None
        and member3.get("member_number") is None)


def _multisig_memo_cpi_guard_leg_ok(leg):
    """Main-gate shape for the Token-2022 memo-transfer
    / CPI-guard multisig leg. Pure. The 176-byte
    destination ends with required memos and the CPI
    guard both disabled (both TLVs present, false), the
    176-byte source ends guard-locked under its rotated
    owner, the nested ATA is closed by the
    RecoverNested CPI with its rent in the wallet, and
    the destination ATA holds the recovered balance on
    top of its own."""
    cases = leg.get("cases") or []
    members = leg.get("members") or []
    mint = leg.get("mint_decoded") or {}
    src = leg.get("src_decoded") or {}
    dst = leg.get("dst_decoded") or {}
    return bool(
        leg.get("all_agree")
        and leg.get("pre_state_match")
        and leg.get("token_program_id")
            == behavior.TOKEN_2022_PROGRAM_ID
        and leg.get("memo_program_id")
            == memo_bridge.MEMO_PROGRAM_ID
        and leg.get("multisig_len") == MULTISIG_LEN
        and len(members) == 3
        and len(set(members)) == 3
        and leg.get("account_len") == MC_ACCOUNT_LEN
        and leg.get("plain_len") == MC_PLAIN_LEN
        and leg.get("ata_len") == MC_ATA_LEN
        and leg.get("src_amount_after") == 767977
        and leg.get("dst_amount_after") == 232419
        and leg.get("supply_after") == 1424645
        and leg.get("memo_dst_after") is False
        and leg.get("cpi_dst_after") is False
        and leg.get("cpi_src_after") is True
        and leg.get("src_owner_after")
            == leg.get("new_holder")
        and leg.get("delegated_amount_after") == 0
        and leg.get("dst_tail_hex")
            == "0208000100000b00010000"
        and leg.get("src_tail_hex")
            == "020b000100010000000000"
        and leg.get("nested_closed")
        and leg.get("dest_ata_amount_after") == 424249
        and isinstance(leg.get("ata_rent_lamports"), int)
        and leg.get("ata_rent_lamports") > 0
        and leg.get("wallet_lamports_after")
            == leg.get("ata_rent_lamports")
        and [c.get("label") for c in cases] == ['enable-memo-one-member',
             'enable-memo-duplicate-member',
             'enable-memo-member-and-nonmember',
             'enable-memo-wrong-authority',
             'enable-memo-invalid-subdiscriminant',
             'enable-memo-two-members',
             'enable-memo-again-other-pair',
             'enable-memo-trailing-byte-two-members',
             'transfer-checked-no-memo',
             'transfer-checked-memo-after',
             'transfer-checked-memo-not-immediate',
             'transfer-checked-empty-memo',
             'transfer-plain-no-memo',
             'transfer-plain-zero-account-memo',
             'mint-to-memo-destination-no-memo',
             'transfer-out-of-memo-destination-no-memo',
             'approve-delegate',
             'delegate-transfer-no-memo',
             'delegate-transfer-with-memo',
             'disable-memo-one-member',
             'disable-memo-two-members',
             'transfer-no-memo-after-disable',
             'disable-memo-again-two-members',
             'enable-cpi-guard-destination-one-member',
             'enable-cpi-guard-invalid-subdiscriminant',
             'enable-cpi-guard-destination-two-members',
             'enable-cpi-guard-trailing-byte-two-members',
             'transfer-into-cpi-guard-destination-direct',
             'disable-cpi-guard-destination-one-member',
             'disable-cpi-guard-destination-two-members',
             'enable-cpi-guard-source-unsigned',
             'enable-cpi-guard-source-wrong-authority',
             'enable-cpi-guard-source',
             'transfer-from-cpi-guard-source-direct',
             'approve-from-cpi-guard-source-direct',
             'delegate-transfer-from-cpi-guard-source-direct',
             'burn-from-cpi-guard-source-direct',
             'rotate-owner-while-cpi-guard-locked',
             'disable-cpi-guard-source',
             'rotate-owner-after-disable',
             'enable-cpi-guard-source-by-former-owner',
             'enable-cpi-guard-source-by-new-owner',
             'enable-memo-plain-account-no-space',
             'enable-cpi-guard-plain-account-no-space',
             'enable-memo-destination-ata-no-space',
             'enable-cpi-guard-destination-ata-no-space',
             'recover-nested-cpi',
             'recover-nested-again']
        and [c.get("actual_ok") for c in cases] == [False,
             False,
             False,
             False,
             False,
             True,
             True,
             True,
             False,
             False,
             False,
             True,
             False,
             True,
             True,
             True,
             True,
             False,
             True,
             False,
             True,
             True,
             True,
             False,
             False,
             True,
             True,
             True,
             False,
             True,
             False,
             False,
             True,
             True,
             True,
             True,
             True,
             False,
             True,
             True,
             False,
             True,
             False,
             False,
             False,
             False,
             True,
             False]
        and [c.get("error_kind") for c in cases] == ['MissingRequiredSignature',
             'MissingRequiredSignature',
             'MissingRequiredSignature',
             'Custom',
             'Custom',
             None,
             None,
             None,
             'Custom',
             'Custom',
             'Custom',
             None,
             'Custom',
             None,
             None,
             None,
             None,
             'Custom',
             None,
             'MissingRequiredSignature',
             None,
             None,
             None,
             'MissingRequiredSignature',
             'Custom',
             None,
             None,
             None,
             'MissingRequiredSignature',
             None,
             'MissingRequiredSignature',
             'Custom',
             None,
             None,
             None,
             None,
             None,
             'Custom',
             None,
             None,
             'Custom',
             None,
             'InvalidAccountData',
             'InvalidAccountData',
             'InvalidAccountData',
             'InvalidAccountData',
             None,
             'IllegalOwner']
        and [c.get("signers") for c in cases] == [['member_a'],
             ['member_a'],
             ['member_a', 'mallory'],
             ['mallory'],
             ['member_a', 'member_b'],
             ['member_a', 'member_b'],
             ['member_b', 'member_c'],
             ['member_a', 'member_c'],
             ['holder'],
             ['holder'],
             ['holder'],
             ['holder'],
             ['holder'],
             ['holder'],
             [],
             ['member_a', 'member_b'],
             ['holder'],
             ['delegate'],
             ['delegate'],
             ['member_c'],
             ['member_a', 'member_c'],
             ['holder'],
             ['member_b', 'member_c'],
             ['member_a'],
             ['member_a', 'member_b'],
             ['member_a', 'member_b'],
             ['member_b', 'member_c'],
             ['holder'],
             ['member_b'],
             ['member_a', 'member_c'],
             [],
             ['mallory'],
             ['holder'],
             ['holder'],
             ['holder'],
             ['delegate'],
             ['holder'],
             ['holder'],
             ['holder'],
             ['holder'],
             ['holder'],
             ['new_holder'],
             ['holder'],
             ['holder'],
             ['wallet'],
             ['wallet'],
             ['wallet'],
             ['wallet']]
        and [c.get("instruction_count") for c in cases] == [1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             2,
             3,
             2,
             1,
             2,
             1,
             1,
             1,
             1,
             2,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1,
             1]
        and all(c.get("state_match")
                and c.get("lamports_match") for c in cases)
        and all(c.get("unchanged") for c in cases
                if not c.get("actual_ok"))
        and all((leg.get("bytes_match") or {}).values())
        and len(leg.get("bytes_match") or {}) == 10
        and (leg.get("multisig_decoded") or {}).get("m")
            == MULTISIG_M
        and (leg.get("multisig_decoded") or {}).get(
            "members") == members
        and mint.get("supply") == 1424645
        and mint.get("decimals") == behavior.DECIMALS
        and mint.get("freeze_authority") is None
        and src.get("amount") == 767977
        and src.get("owner") == leg.get("new_holder")
        and src.get("delegated_amount") == 0
        and src.get("delegate") is None
        and dst.get("amount") == 232419
        and dst.get("owner")
            == leg.get("multisig_account"))


def _lookup_table_leg_ok(leg):
    """Main-gate shape for the Address Lookup Table leg.
    Pure. All 27 cases agree with the model byte for byte,
    table A ends deactivated holding the duplicate address,
    and table B ends frozen with no authority."""
    table_a = (leg.get("table_a") or {}).get("decoded") or {}
    table_b = (leg.get("table_b") or {}).get("decoded") or {}
    addresses_a = table_a.get("addresses") or []
    return bool(
        leg.get("fixture_matches_pin")
        and leg.get("all_agree")
        and len(leg.get("cases", [])) == 27
        and all(c.get("state_match")
                and c.get("lamports_match")
                and c.get("owner_match")
                and c.get("cpi_match")
                for c in leg.get("cases", []))
        and leg.get("tie_verdict") == "match"
        and leg.get("receipt_verdict") == "fresh"
        and (leg.get("readback") or {}).get(
            "bytecode_sha256") == leg.get("pin_sha256")
        and (leg.get("readback") or {}).get(
            "upgrade_authority") is None
        and table_a.get("deactivation_slot")
            not in (None, LOOKUP_TABLE_NEVER_DEACTIVATED)
        and len(addresses_a) == 3
        and addresses_a[0] == addresses_a[2]
        and table_a.get("last_extended_slot_start_index") == 2
        and table_b.get("authority") is None
        and table_b.get("deactivation_slot")
            == LOOKUP_TABLE_NEVER_DEACTIVATED
        and len(table_b.get("addresses") or []) == 2)


def _lookup_table_close_cap_leg_ok(leg):
    """Main-gate shape for the lookup-table close/cap
    leg. Pure. All 22 cases agree with the model byte
    for byte, the cap table ends at exactly 256
    addresses, and the cooldown table is closed with
    its rent in the recipient after its deactivation
    slot left SlotHashes."""
    cases = leg.get("cases") or []
    cap = (leg.get("cap_table") or {}).get("decoded") or {}
    cooldown = leg.get("cooldown_table") or {}
    wait = leg.get("cooldown_wait") or {}
    close_case = next(
        (c for c in cases
         if c.get("name")
         == "close_cooldown_after_cooldown"), {})
    return bool(
        leg.get("fixture_matches_pin")
        and leg.get("all_agree")
        and len(cases) == 22
        # Membership evidence, not just outcomes: both
        # creates' recent slots were already in the
        # pre-send SlotHashes read (a current-slot recent
        # slot is absent there on Agave and flips before
        # execution, desyncing the model), the immediate
        # close's deactivation slot was still in it, and
        # the stale re-create's recent slot was out of it.
        and cases[0].get("recent_slot_in_slot_hashes")
            is True
        and cases[3].get("deactivation_in_slot_hashes")
            is True
        and cases[4].get("recent_slot_in_slot_hashes")
            is True
        and cases[21].get("recent_slot_in_slot_hashes")
            is False
        and [c.get("name") for c in cases] == [
            "create_cooldown_table",
            "extend_cooldown_table",
            "deactivate_cooldown_table",
            "close_cooldown_immediately",
            "create_cap_table",
            "extend_cap_to_30", "extend_cap_to_60",
            "extend_cap_to_90", "extend_cap_to_120",
            "extend_cap_to_150", "extend_cap_to_180",
            "extend_cap_to_210", "extend_cap_to_240",
            "extend_cap_to_255",
            "extend_cap_crossing_255_plus_2",
            "extend_cap_to_256", "extend_cap_past_256",
            "extend_cap_empty_at_256",
            "close_cooldown_wrong_authority",
            "close_cooldown_after_cooldown",
            "close_cooldown_again_absent",
            "recreate_cooldown_table_stale_recent_slot"]
        and [c.get("actual_ok") for c in cases] == [
            True, True, True, False,
            True, True, True, True, True, True, True,
            True, True, True, False, True, False, False,
            False, True, False, False]
        and [c.get("error_kind") for c in cases] == [
            None, None, None, "InvalidArgument",
            None, None, None, None, None, None, None,
            None, None, None, "InvalidInstructionData",
            None, "InvalidArgument", "InvalidArgument",
            "IncorrectAuthority", None,
            "InvalidAccountOwner",
            "InvalidInstructionData"]
        and all(c.get("state_match")
                and c.get("lamports_match")
                and c.get("owner_match")
                and c.get("cpi_match") for c in cases)
        and leg.get("tie_verdict") == "match"
        and leg.get("receipt_verdict") == "fresh"
        and (leg.get("readback") or {}).get(
            "bytecode_sha256") == leg.get("pin_sha256")
        and (leg.get("readback") or {}).get(
            "upgrade_authority") is None
        and len(cap.get("addresses") or [])
            == LOOKUP_TABLE_MAX_ADDRESSES
        and cap.get("addresses")
            == leg.get("cap_addresses_expected")
        and (leg.get("cap_table") or {}).get("data_len")
            == LOOKUP_TABLE_META_LEN
            + 32 * LOOKUP_TABLE_MAX_ADDRESSES
        and cooldown.get("decoded") is None
        and cooldown.get("lamports") == 0
        and leg.get("recipient_lamports_delta")
            == leg.get("table_lamports_before_close") > 0
        and leg.get("recipient_lamports_before_close") == 0
        and wait.get(
            "deactivation_in_slot_hashes_after_wait")
            is False
        and (close_case.get("execution_slot") or 0)
            - (leg.get("deactivation_slot") or 0)
            >= LOOKUP_TABLE_CLOSE_COOLDOWN_SLOTS
        and close_case.get(
            "deactivation_in_slot_hashes") is False)


def _v0_lookup_leg_ok(leg):
    steps = leg.get("steps") or []
    return bool(
        leg.get("all_agree")
        and leg.get("program_id") == ALT_PROGRAM_ID
        and leg.get("table_owner") == ALT_PROGRAM_ID
        and [s.get("step") for s in steps] == [
            "createLookupTable", "extendWrongAuthority",
            "extendLookupTable", "freezeLookupTable",
            "v0TransferCheckedAndMemo", "extendAfterFreeze"]
        and [s.get("err") is None for s in steps]
        == [True, False, True, True, True, False]
        and steps[1].get("unchanged")
        and steps[5].get("unchanged")
        and (leg.get("created") or {}).get("addresses") == []
        and (leg.get("extended") or {}).get("addresses")
        == leg.get("expected_addresses")
        and len(leg.get("expected_addresses") or []) == 3
        and (leg.get("frozen") or {}).get("authority") is None
        and (leg.get("frozen") or {}).get("active")
        and leg.get("token_bytes_match")
        and leg.get("src_amount_before") == leg.get("minted")
        and leg.get("dst_amount_before") == 0
        and leg.get("src_amount_after")
        == leg.get("minted") - leg.get("moved")
        and leg.get("dst_amount_after") == leg.get("moved")
        and leg.get("v0_version") == 0
        and leg.get("loaded_match")
        and leg.get("out_of_range_rejected")
        and leg.get("unchanged_after_out_of_range"))



def _lifecycle_ok(out):
    """Main-gate shape for the lifecycle core. Pure."""
    life = out.get("lifecycle") or {}
    receipt = out.get("receipt") or {}
    steps = out.get("steps") or []
    loader = life.get("loader_completion") or {}
    return bool(
        receipt.get("elf_hash_matches")
        and receipt.get("authority_is_deployer")
        and len(steps) >= 4
        and all(s["err"] is None for s in steps[:3])
        and steps[3]["err"] is not None
        and all(s["err"] is None
                for s in life.get("steps", []))
        and life.get("receipt_stale_after_upgrade")
        and life.get("receipt_stale_after_rotation")
        and life.get("immutable_at_end")
        and life.get("upgrade_after_immutable_rejected")
        and life.get("elf_unchanged_after_rejected_upgrade")
        and life.get("receipt_verdict_sequence") == [
            "fresh", "stale", "fresh", "stale", "fresh"]
        and life.get("final_receipt_authority") is None
        and life.get("refusals_all_rejected")
        and life.get("unchanged_after_refusals")
        and life.get("receipt_fresh_after_refusals")
        and loader.get("extend_grew_space")
        and (loader.get("close_programdata") or {}).get(
            "err") is None
        and loader.get("programdata_lamports_after_close")
            == 0
        and (loader.get("close_buffer") or {}).get(
            "err") is None
        and loader.get("buffer_lamports_after_close") == 0
        and (loader.get("close_buffer_wrong_authority")
             or {}).get("err") is not None
        and (out.get("backend") != "agave"
             or ((life.get("tx_evidence") or {}).get(
                     "settle", {}).get("compute_units")
                 or 0) > 0))


def _memo_leg_ok(leg):
    """Main-gate shape for the Memo leg. Pure."""
    return bool(
        leg.get("fixture_matches_pin")
        and leg.get("all_agree")
        and len(leg.get("cases", [])) == 8
        and leg.get("tie_verdict") == "match"
        and leg.get("receipt_verdict") == "fresh"
        and (leg.get("readback") or {}).get(
            "bytecode_sha256") == leg.get("pin_sha256")
        and (leg.get("readback") or {}).get(
            "upgrade_authority") is None)


def _run_ok(out):
    """Gate for a run() result: every leg in legs_run
    must pass its leg gate; legs not run are not
    required. A full run (legs_run == LEG_NAMES) is
    gated exactly as before the filter existed. Pure."""
    if out.get("level") != "test-validator":
        return False
    selected = out.get("legs_run") or []
    if not selected or any(name not in LEG_NAMES
                            for name in selected):
        return False
    token_2022 = behavior.TOKEN_2022_PROGRAM_ID
    gates = {
        "lifecycle": lambda: _lifecycle_ok(out),
        "memo": lambda: _memo_leg_ok(out.get("memo") or {}),
        "token": lambda: _token_leg_ok(
            out.get("token") or {}),
        "token_2022": lambda: _token_leg_ok(
            out.get("token_2022") or {})
            and bool((out.get("token_2022") or {}).get(
                "extension")),
        "associated_token": lambda: _ata_leg_ok(
            out.get("associated_token") or {},
            behavior.TOKEN_PROGRAM_ID),
        "associated_token_2022": lambda: _ata_leg_ok(
            out.get("associated_token_2022") or {},
            token_2022),
        "associated_token_recover_nested":
            lambda: _recover_nested_leg_ok(
                out.get("associated_token_recover_nested")
                or {}),
        "associated_token_recover_nested_2022":
            lambda: _recover_nested_leg_ok(
                out.get(
                    "associated_token_recover_nested_2022")
                or {}, token_2022),
        "associated_token_recover_nested_2022_extension":
            lambda: _recover_nested_extension_leg_ok(
                out.get(
                    "associated_token_recover_nested_2022"
                    "_extension") or {}),
        "associated_token_recover_nested_destination":
            lambda: _recover_nested_destination_leg_ok(
                out.get(
                    "associated_token_recover_nested"
                    "_destination") or {}),
        "associated_token_recover_nested_destination_2022":
            lambda: _recover_nested_destination_leg_ok(
                out.get(
                    "associated_token_recover_nested"
                    "_destination_2022") or {}, token_2022),
        "token_multisig": lambda: _multisig_leg_ok(
            out.get("token_multisig") or {}),
        "token_2022_multisig": lambda: _multisig_leg_ok(
            out.get("token_2022_multisig") or {}, token_2022),
        "token_multisig_authority":
            lambda: _multisig_authority_leg_ok(
                out.get("token_multisig_authority") or {}),
        "token_2022_multisig_authority":
            lambda: _multisig_authority_leg_ok(
                out.get("token_2022_multisig_authority")
                or {}, token_2022),
        "token_multisig_delegate_close":
            lambda: _multisig_delegate_close_leg_ok(
                out.get("token_multisig_delegate_close")
                or {}),
        "token_2022_multisig_delegate_close":
            lambda: _multisig_delegate_close_leg_ok(
                out.get("token_2022_multisig_delegate_close")
                or {}, token_2022),
        "token_multisig_owner_delegate":
            lambda: _multisig_owner_delegate_leg_ok(
                out.get("token_multisig_owner_delegate")
                or {}),
        "token_2022_multisig_owner_delegate":
            lambda: _multisig_owner_delegate_leg_ok(
                out.get("token_2022_multisig_owner_delegate")
                or {}, token_2022),
        "token_multisig_set_authority":
            lambda: _multisig_set_authority_leg_ok(
                out.get("token_multisig_set_authority")
                or {}),
        "token_2022_multisig_set_authority":
            lambda: _multisig_set_authority_leg_ok(
                out.get("token_2022_multisig_set_authority")
                or {}, token_2022),
        "token_multisig_checked_burn":
            lambda: _multisig_checked_burn_leg_ok(
                out.get("token_multisig_checked_burn")
                or {}),
        "token_2022_multisig_checked_burn":
            lambda: _multisig_checked_burn_leg_ok(
                out.get("token_2022_multisig_checked_burn")
                or {}, token_2022),
        "token_multisig_delegate_burn":
            lambda: _multisig_delegate_burn_leg_ok(
                out.get("token_multisig_delegate_burn")
                or {}),
        "token_2022_multisig_delegate_burn":
            lambda: _multisig_delegate_burn_leg_ok(
                out.get("token_2022_multisig_delegate_burn")
                or {}, token_2022),
        "token_multisig_native":
            lambda: _multisig_native_leg_ok(
                out.get("token_multisig_native") or {}),
        "token_2022_multisig_native":
            lambda: _multisig_native_leg_ok(
                out.get("token_2022_multisig_native") or {},
                token_2022),
        "token_multisig_init_shapes":
            lambda: _multisig_init_shapes_leg_ok(
                out.get("token_multisig_init_shapes") or {}),
        "token_2022_multisig_init_shapes":
            lambda: _multisig_init_shapes_leg_ok(
                out.get("token_2022_multisig_init_shapes")
                or {}, token_2022),
        "token_multisig_account_init":
            lambda: _multisig_account_init_leg_ok(
                out.get("token_multisig_account_init")
                or {}),
        "token_2022_multisig_account_init":
            lambda: _multisig_account_init_leg_ok(
                out.get("token_2022_multisig_account_init")
                or {}, token_2022),
        "token_multisig_mint_init":
            lambda: _multisig_mint_init_leg_ok(
                out.get("token_multisig_mint_init") or {}),
        "token_2022_multisig_mint_init":
            lambda: _multisig_mint_init_leg_ok(
                out.get("token_2022_multisig_mint_init")
                or {}, token_2022),
        "token_multisig_query":
            lambda: _multisig_query_leg_ok(
                out.get("token_multisig_query") or {}),
        "token_2022_multisig_query":
            lambda: _multisig_query_leg_ok(
                out.get("token_2022_multisig_query") or {},
                token_2022),
        "token_multisig_data_shapes":
            lambda: _multisig_data_shapes_leg_ok(
                out.get("token_multisig_data_shapes") or {}),
        "token_2022_multisig_data_shapes":
            lambda: _multisig_data_shapes_leg_ok(
                out.get("token_2022_multisig_data_shapes")
                or {}, token_2022),
        "token_2022_multisig_extensions":
            lambda: _multisig_extension_leg_ok(
                out.get("token_2022_multisig_extensions")
                or {}),
        "token_2022_multisig_default_state":
            lambda: _multisig_default_state_leg_ok(
                out.get("token_2022_multisig_default_state")
                or {}),
        "token_2022_multisig_nontransferable_interest":
            lambda: _multisig_nontransferable_interest_leg_ok(
                out.get(
                    "token_2022_multisig"
                    "_nontransferable_interest") or {}),
        "token_2022_multisig_metadata_pointer":
            lambda: _multisig_metadata_pointer_leg_ok(
                out.get(
                    "token_2022_multisig"
                    "_metadata_pointer") or {}),
        "token_2022_multisig_memo_cpi_guard":
            lambda: _multisig_memo_cpi_guard_leg_ok(
                out.get(
                    "token_2022_multisig"
                    "_memo_cpi_guard") or {}),
        "token_2022_multisig_group_member":
            lambda: _multisig_group_member_leg_ok(
                out.get(
                    "token_2022_multisig"
                    "_group_member") or {}),
        "address_lookup_table": lambda: _lookup_table_leg_ok(
            out.get("address_lookup_table") or {}),
        "address_lookup_table_close_cap": lambda:
            _lookup_table_close_cap_leg_ok(
                out.get("address_lookup_table_close_cap")
                or {}),
        "v0_lookup_table": lambda: _v0_lookup_leg_ok(
            out.get("v0_lookup_table") or {}),
    }
    return all(gates[name]() for name in selected)


def main():
    try:
        out = run()
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2))
    return 0 if _run_ok(out) else 1


if __name__ == "__main__":
    sys.path.insert(0, str(HERE))
    raise SystemExit(main())
