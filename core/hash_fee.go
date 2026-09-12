// Copyright 2026 The op-geth Authors.
// Hash-Only L2 — ECDSA-free OP Stack rollup — Payment Fee Config
// SPDX-License-Identifier: LGPL-2.1-or-later

package core

import (
	"bytes"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/holiman/uint256"
)

// PaymentFeeConfigAddress is the predeploy address holding the global
// Goods-&-Services payment fee configuration (PayPal-style Friends&Family
// vs Goods&Services split — see onyx-app SpendScreen). Same "virtual
// predeploy" pattern as HandleRegistry/OTADelete/MerchantRegistry: no
// genesis allocation, no EVM bytecode, state lives directly in this
// address's storage trie, written only through the deposit-tx admin hook
// below.
var PaymentFeeConfigAddress = common.HexToAddress("0x4200000000000000000000000000000000000049")

// PaymentFeeConfigAdmin is the sole L1 sender authorized to change the fee
// config — same admin identity as MerchantRegistryAdmin (see that constant's
// doc comment for the 2026-09-12 Safe-migration + address-aliasing note).
var PaymentFeeConfigAdmin = MerchantRegistryAdmin

// BpsBase is the basis-point denominator (10_000 = 100%).
const BpsBase = 10_000

// paymentTypeGoodsServices is the trailing-byte marker a HashRevealTx's Data
// carries to opt a value transfer into the Goods-&-Services fee (see
// splitPaymentFlag). Absent — i.e. no trailing marker byte at all — means
// Friends-&-Family, the default fee-free path, so every tx shape that
// existed before this feature keeps behaving exactly as before.
const paymentTypeGoodsServices = 0x01

// feeSetBpsSelector = keccak256("setFeeBps(uint256)")[:4]
var feeSetBpsSelector = [4]byte{0x72, 0xc2, 0x7b, 0x62}

// feeSetCollectorSelector = keccak256("setFeeCollector(address)")[:4]
var feeSetCollectorSelector = [4]byte{0xa4, 0x2d, 0xce, 0x80}

// PaymentFeeConfigState wraps a vm.StateDB for typed access to
// PaymentFeeConfig storage.
//
// Storage layout (plain slots, no mappings — this is global config, not
// per-address):
//
//	slot 0: feeBps        uint256 (basis points, 0..BpsBase)
//	slot 1: feeCollector  address
type PaymentFeeConfigState struct {
	state vm.StateDB
}

func NewPaymentFeeConfigState(state vm.StateDB) *PaymentFeeConfigState {
	return &PaymentFeeConfigState{state: state}
}

func (f *PaymentFeeConfigState) FeeBps() uint64 {
	v := f.state.GetState(PaymentFeeConfigAddress, common.Hash{})
	return new(big.Int).SetBytes(v[:]).Uint64()
}

func (f *PaymentFeeConfigState) FeeCollector() common.Address {
	v := f.state.GetState(PaymentFeeConfigAddress, common.Hash{31: 1})
	return common.BytesToAddress(v[12:])
}

// ensureAlive mirrors MerchantRegistryState.Register's nonce-bump fix: this
// address has no genesis allocation (nonce=0, balance=0, no code — EIP161-
// "empty"), so Finalise(deleteEmptyObjects=true) would delete it (and any
// storage just written) at the end of the block without this.
func (f *PaymentFeeConfigState) ensureAlive() {
	if f.state.GetNonce(PaymentFeeConfigAddress) == 0 {
		f.state.SetNonce(PaymentFeeConfigAddress, 1, tracing.NonceChangeUnspecified)
	}
}

func (f *PaymentFeeConfigState) SetFeeBps(bps uint64) {
	f.ensureAlive()
	var v common.Hash
	new(big.Int).SetUint64(bps).FillBytes(v[:])
	f.state.SetState(PaymentFeeConfigAddress, common.Hash{}, v)
}

func (f *PaymentFeeConfigState) SetFeeCollector(addr common.Address) {
	f.ensureAlive()
	var v common.Hash
	copy(v[12:], addr[:])
	f.state.SetState(PaymentFeeConfigAddress, common.Hash{31: 1}, v)
}

// paymentFeeAdminPostExec applies PaymentFeeConfig admin writes carried by a
// deposit tx targeting PaymentFeeConfigAddress. Mirrors
// merchantAdminPostExec exactly: deposit txs are L1-forced, so an
// unauthorized sender's tx simply writes nothing.
func paymentFeeAdminPostExec(st *stateTransition, msg *Message) {
	if msg.From != PaymentFeeConfigAdmin {
		return
	}
	data := msg.Data
	fs := NewPaymentFeeConfigState(st.state)
	switch {
	case len(data) >= 36 && bytes.Equal(data[:4], feeSetBpsSelector[:]):
		bps := new(big.Int).SetBytes(data[4:36])
		if bps.Cmp(big.NewInt(BpsBase)) > 0 {
			return // reject >100%: never let a typo silently take the whole payment
		}
		fs.SetFeeBps(bps.Uint64())
	case len(data) >= 36 && bytes.Equal(data[:4], feeSetCollectorSelector[:]):
		fs.SetFeeCollector(common.BytesToAddress(data[4:36]))
	}
}

// splitPaymentFlag inspects a HashRevealTx's raw Data for the trailing
// payment-type marker byte the onyx-app client appends (see txbuilder.ts
// appendPaymentFlag). Returns the calldata with the marker stripped — the
// exact bytes that must reach the EVM/recipient, byte-identical to what
// this tx shape would have carried before this feature existed — plus
// whether Goods & Services (fee-eligible) was selected.
//
// Two recognized shapes carry a marker:
//   - a plain ETH send: pre-existing data is always empty, so a single
//     trailing byte IS the whole (flag-only) payload.
//   - our own ERC20 transfer(address,uint256) calldata: exactly 68 bytes
//     pre-existing, 69 bytes with the marker appended.
//
// Anything else (arbitrary contract calldata, or one of these shapes
// without a marker byte) passes through completely unchanged and is never
// fee-eligible — the fee only ever applies to sends built by this wallet in
// a shape it explicitly recognizes.
func splitPaymentFlag(to common.Address, data []byte, state vm.StateDB) ([]byte, bool) {
	if state.GetCodeSize(to) == 0 {
		if len(data) == 1 {
			return nil, data[0] == paymentTypeGoodsServices
		}
		return data, false
	}
	if len(data) == 69 && bytes.Equal(data[:4], erc20TransferSelector[:]) {
		return data[:68], data[68] == paymentTypeGoodsServices
	}
	return data, false
}

// feeAmount computes bps/BpsBase of amount, floor-rounded. big.Int math
// throughout (not uint256) since it's overflow-free by construction here
// and both callers already hold a big.Int (or convert once at the edge).
func feeAmount(amount *big.Int, bps uint64) *big.Int {
	if bps == 0 || amount.Sign() == 0 {
		return new(big.Int)
	}
	fee := new(big.Int).Mul(amount, new(big.Int).SetUint64(bps))
	return fee.Div(fee, big.NewInt(BpsBase))
}

// callWithGoodsServicesFee is the sole call site for a HashRevealTx's EVM
// execution (see state_transition.go TransitionDb). Friends & Family sends,
// deposit txs, admin writes, and ordinary contract calls are unaffected —
// this only branches when the sender explicitly marked Goods & Services AND
// an admin has configured a nonzero fee + collector.
func callWithGoodsServicesFee(st *stateTransition, msg *Message, value *uint256.Int) ([]byte, uint64, error) {
	if !msg.IsHashRevealTx {
		return st.evm.Call(msg.From, st.to(), msg.Data, st.gasRemaining, value)
	}
	execData, isGoodsServices := splitPaymentFlag(st.to(), msg.Data, st.state)
	if !isGoodsServices {
		return st.evm.Call(msg.From, st.to(), execData, st.gasRemaining, value)
	}
	fs := NewPaymentFeeConfigState(st.state)
	bps, collector := fs.FeeBps(), fs.FeeCollector()
	if bps == 0 || collector == (common.Address{}) {
		// No fee configured — behaves exactly like Friends & Family.
		return st.evm.Call(msg.From, st.to(), execData, st.gasRemaining, value)
	}
	if len(execData) == 68 && bytes.Equal(execData[:4], erc20TransferSelector[:]) && st.state.GetCodeSize(st.to()) > 0 {
		return callERC20TransferWithFee(st, msg, execData, bps, collector)
	}
	return callValueTransferWithFee(st, msg, execData, value, bps, collector)
}

// callValueTransferWithFee splits a plain native-ETH send: recipientValue
// (= value - fee) moves via the normal evm.Call, and fee moves directly
// between balances (no separate EVM call needed — a plain-address recipient
// has no code to execute, so a second Call would just be another
// balance-only transfer at extra gas cost for no benefit).
func callValueTransferWithFee(st *stateTransition, msg *Message, execData []byte, value *uint256.Int, bps uint64, collector common.Address) ([]byte, uint64, error) {
	fee := feeAmount(value.ToBig(), bps)
	if fee.Sign() == 0 {
		return st.evm.Call(msg.From, st.to(), execData, st.gasRemaining, value)
	}
	feeU256, overflow := uint256.FromBig(fee)
	if overflow { // unreachable (fee <= value, which already fits), kept as a hard safety net
		return st.evm.Call(msg.From, st.to(), execData, st.gasRemaining, value)
	}
	recipientValue := new(uint256.Int).Sub(value, feeU256)
	ret, leftoverGas, vmerr := st.evm.Call(msg.From, st.to(), execData, st.gasRemaining, recipientValue)
	if vmerr == nil {
		st.state.SubBalance(msg.From, feeU256, tracing.BalanceChangeTransfer)
		st.state.AddBalance(collector, feeU256, tracing.BalanceChangeTransfer)
	}
	return ret, leftoverGas, vmerr
}

// callERC20TransferWithFee splits a transfer(address,uint256) call into two
// real calls against the token contract — transfer(recipient, amount-fee)
// then transfer(feeCollector, fee) — so the fee is collected in the same
// token being sent, using the contract's own (correct-by-construction)
// balance-accounting code rather than us guessing its storage layout.
func callERC20TransferWithFee(st *stateTransition, msg *Message, execData []byte, bps uint64, collector common.Address) ([]byte, uint64, error) {
	amount := new(big.Int).SetBytes(execData[36:68])
	fee := feeAmount(amount, bps)
	if fee.Sign() == 0 {
		return st.evm.Call(msg.From, st.to(), execData, st.gasRemaining, new(uint256.Int))
	}
	recipientAmount := new(big.Int).Sub(amount, fee)

	recipientData := make([]byte, 68)
	copy(recipientData, execData[:36])
	recipientAmount.FillBytes(recipientData[36:68])

	ret, gasRemaining, vmerr := st.evm.Call(msg.From, st.to(), recipientData, st.gasRemaining, new(uint256.Int))
	if vmerr != nil {
		return ret, gasRemaining, vmerr
	}

	feeData := make([]byte, 68)
	copy(feeData[0:4], erc20TransferSelector[:])
	copy(feeData[4+12:36], collector[:])
	fee.FillBytes(feeData[36:68])

	_, gasAfterFee, feeErr := st.evm.Call(msg.From, st.to(), feeData, gasRemaining, new(uint256.Int))
	if feeErr != nil {
		// Fee-collection sub-call failed (e.g. caller under-budgeted gas) — never
		// punish the sender for our fee-collection cost: the primary transfer the
		// user asked for already succeeded, so let the tx succeed with only the
		// platform fee silently uncollected instead of reverting a good payment.
		return ret, gasRemaining, nil
	}
	return ret, gasAfterFee, nil
}
