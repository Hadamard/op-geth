// Copyright 2025 The op-geth Authors.
// Hash-Only L2 — ECDSA-free OP Stack rollup — Merchant Registry
// SPDX-License-Identifier: LGPL-2.1-or-later

package core

import (
	"bytes"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/vm"
)

// MerchantRegistryAddress is the predeploy address of the MerchantRegistry on L2.
// Like HandleRegistry/OTADelete, this is a "virtual" predeploy: no genesis
// allocation, no EVM bytecode — state lives directly in this address's storage
// trie via vm.StateDB, written only through the deposit-tx admin hook below.
var MerchantRegistryAddress = common.HexToAddress("0x4200000000000000000000000000000000000048")

// MerchantRegistryAdmin is the sole L1 sender authorized to register/remove merchants.
//
// As of the 2026-09-12 admin-key -> multisig migration, this is the L1-to-L2 ALIAS of the
// 2-of-3 Gnosis Safe at 0xD9ABc9816677F6195237F4bd4ebfb67bEbe7aB43 (Sepolia), NOT the Safe's raw
// address. Unlike the plain L1 msg.sender checks in OptimismPortalHashExtension.sol
// (PREDEPLOY_UPGRADE_ADMIN — no aliasing needed there, see that file's v10 changelog note), this
// constant is compared against msg.From on an L2 tx DERIVED from an L1 depositTransaction() call.
// OptimismPortal2.sol:707-711 always aliases the sender when the L1 caller is a contract
// (`!EOA.isSenderEOA()`) — a Safe executing via execTransaction() calls out as itself, a
// contract, so it IS aliased. The single EOA this replaced was never aliased (EOA senders
// aren't), which is why this constant used to hold the raw admin address directly.
//
// Alias formula (AddressAliasHelper.sol): (uint160(safeAddr) + 0x1111000000000000000000000000000000001111) mod 2^160
// Cross-verified via two independent computations before deploying — see
// /root/.claude/plans/tidy-sauteeing-sunrise.md.
var MerchantRegistryAdmin = common.HexToAddress("0xeaBcC9816677f6195237f4bD4EbFb67bEBE7BC54")

// merchantRegisterSelector = keccak256("registerMerchant(address,bytes32)")[:4]
var merchantRegisterSelector = [4]byte{0xcc, 0xf2, 0xfe, 0x8e}

// merchantRemoveSelector = keccak256("removeMerchant(address)")[:4]
var merchantRemoveSelector = [4]byte{0x13, 0x3a, 0xda, 0xb6}

// erc20TransferSelector = keccak256("transfer(address,uint256)")[:4]
var erc20TransferSelector = [4]byte{0xa9, 0x05, 0x9c, 0xbb}

// MerchantRegistryState wraps a vm.StateDB for typed access to MerchantRegistry storage.
//
// Storage layout:
//   slot 0: isMerchant    mapping(address => bool)
//   slot 1: merchantName  mapping(address => bytes32) — raw UTF-8, right-padded, same
//           convention as HandleRegistry usernames (see HandleDataToName).
type MerchantRegistryState struct {
	state vm.StateDB
}

func NewMerchantRegistryState(state vm.StateDB) *MerchantRegistryState {
	return &MerchantRegistryState{state: state}
}

// IsMerchant reports whether addr is a currently-registered merchant.
func (m *MerchantRegistryState) IsMerchant(addr common.Address) bool {
	slot := mappingSlot(addrToHash(addr), uint64(0))
	v := m.state.GetState(MerchantRegistryAddress, slot)
	return v != (common.Hash{})
}

// Register marks addr as a merchant with the given display name.
func (m *MerchantRegistryState) Register(addr common.Address, name [32]byte) {
	// MerchantRegistryAddress has no genesis allocation (same "virtual predeploy"
	// pattern as HandleRegistry/OTADelete) — nonce=0, balance=0, no code makes it
	// EIP161-"empty", which Finalise(deleteEmptyObjects=true) deletes at the end
	// of the block, silently wiping any storage just written here. A permanent,
	// one-time nonce bump keeps the account alive for good; harmless since this
	// address never sends a transaction of its own.
	if m.state.GetNonce(MerchantRegistryAddress) == 0 {
		m.state.SetNonce(MerchantRegistryAddress, 1, tracing.NonceChangeUnspecified)
	}
	isSlot := mappingSlot(addrToHash(addr), uint64(0))
	var one common.Hash
	one[31] = 1
	m.state.SetState(MerchantRegistryAddress, isSlot, one)
	nameSlot := mappingSlot(addrToHash(addr), uint64(1))
	m.state.SetState(MerchantRegistryAddress, nameSlot, common.Hash(name))
}

// Remove clears addr's merchant status and name.
func (m *MerchantRegistryState) Remove(addr common.Address) {
	isSlot := mappingSlot(addrToHash(addr), uint64(0))
	m.state.SetState(MerchantRegistryAddress, isSlot, common.Hash{})
	nameSlot := mappingSlot(addrToHash(addr), uint64(1))
	m.state.SetState(MerchantRegistryAddress, nameSlot, common.Hash{})
}

// isSystemPredeployAddress reports whether addr is one of this chain's own
// protocol predeploys — these must never be registrable as a merchant, since
// e.g. StealthPool is the "recipient" op-geth sees for the email-claim flow's
// opaque registerOTA/depositAndAnnounce calldata, and must always stay outside
// merchant-fee accounting.
func isSystemPredeployAddress(addr common.Address) bool {
	switch addr {
	case NullifierTreeAddress, StealthPoolAddress, HandleRegistryAddress,
		OTADeleteAddress, MerchantRegistryAddress, PaymentFeeConfigAddress:
		return true
	}
	return false
}

// resolveSpendRecipient returns the human recipient of a Spend RevealTx: `to`
// itself for ETH sends, or the decoded ERC20 transfer() recipient when `to` is
// a token contract and `data` is transfer(address,uint256)-shaped. tx.To is
// the token contract for ERC20 sends (see onyx-app buildERC20TransferData),
// not the actual recipient, so merchant-gating must look inside the calldata.
//
// The `to` must actually be a contract before its calldata is trusted this way —
// otherwise a plain ETH send to a merchant OTA with `data` crafted to look like a
// transfer(address,uint256) call would resolve to the fake address instead of the
// real (merchant) recipient, since a plain EOA/OTA `to` ignores calldata entirely
// and the ETH still lands with the merchant. That would make merchant-fee gating
// trivially bypassable by anyone appending 4 bytes + a fake address.
func resolveSpendRecipient(to common.Address, data []byte, state vm.StateDB) common.Address {
	if len(data) >= 36 && bytes.Equal(data[:4], erc20TransferSelector[:]) && state.GetCodeSize(to) > 0 {
		return common.BytesToAddress(data[4:36])
	}
	return to
}

// merchantAdminPostExec applies MerchantRegistry admin writes carried by a
// deposit tx targeting MerchantRegistryAddress. Deposit txs are L1-forced —
// they always land in the block regardless of authorization, so an
// unauthorized sender's tx simply writes nothing (mirrors a Solidity
// onlyOwner revert, implemented in Go since there's no bytecode to revert).
//
// Bounds checks here are safety-critical: this runs on every deposit tx
// targeting this address on the live sequencer, and a panic on malformed
// data would be block-fatal, not just tx-rejecting.
func merchantAdminPostExec(st *stateTransition, msg *Message) {
	if msg.From != MerchantRegistryAdmin {
		return
	}
	data := msg.Data
	ms := NewMerchantRegistryState(st.state)
	switch {
	case len(data) >= 68 && bytes.Equal(data[:4], merchantRegisterSelector[:]):
		addr := common.BytesToAddress(data[4:36])
		if isSystemPredeployAddress(addr) {
			return
		}
		var name [32]byte
		copy(name[:], data[36:68])
		ms.Register(addr, name)
	case len(data) >= 36 && bytes.Equal(data[:4], merchantRemoveSelector[:]):
		ms.Remove(common.BytesToAddress(data[4:36]))
	}
}
