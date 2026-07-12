// Copyright 2026 The op-geth Authors.
// Hash-Only L2 — regression test for the gas-free-tx value-balance check
// SPDX-License-Identifier: LGPL-2.1-or-later

package txpool

// TestValidateTransactionWithState_GasFreeStillChecksValue guards against a
// bug found live 2026-07-12 shortly after merchant-gated gas exemption
// shipped: ValidateTransactionWithState skipped the ENTIRE balance check
// (gas AND value) for gas-free hash txs, not just the gas portion. A
// RevealTx sending more ETH than the account actually held (an ordinary
// non-merchant send, which is gas-free) was accepted into the pool, handed
// the caller a fake-success tx hash, then silently failed at every
// block-inclusion attempt and vanished without a trace — no error ever
// reached the app. The fix: gas-free txs still need balance >= value.

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

func newTestStateWithBalance(t *testing.T, addr common.Address, wei *big.Int) *state.StateDB {
	t.Helper()
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}
	bal, overflow := uint256.FromBig(wei)
	if overflow {
		t.Fatalf("balance overflow")
	}
	statedb.SetBalance(addr, bal, tracing.BalanceChangeUnspecified)
	return statedb
}

func noopOptsWithState(statedb *state.StateDB) *ValidationOptionsWithState {
	return &ValidationOptionsWithState{
		State:               statedb,
		ExistingExpenditure: func(common.Address) *big.Int { return big.NewInt(0) },
		ExistingCost:        func(common.Address, uint64) *big.Int { return nil },
	}
}

func buildRevealTx(from, to common.Address, value *big.Int, nonce uint64) *types.Transaction {
	inner := &types.HashRevealTx{
		ChainID:   params.AllEthashProtocolChanges.ChainID,
		From:      from,
		Nonce:     nonce,
		To:        &to,
		Value:     value,
		Gas:       21000,
		GasFeeCap: big.NewInt(1_000_000),
		GasTipCap: big.NewInt(1),
	}
	return types.NewTx(inner)
}

func TestValidateTransactionWithState_GasFreeStillChecksValue(t *testing.T) {
	from := common.HexToAddress("0x00000000000000000000000000000000c0ffee")
	nonMerchant := common.HexToAddress("0x000000000000000000000000000000000000dead")
	balance, _ := new(big.Int).SetString("200000000000000000", 10)   // 0.2 ETH — matches the live incident
	overspend, _ := new(big.Int).SetString("3330000000000000000", 10) // 3.33 ETH — matches the live incident

	signer := types.LatestSignerForChainID(params.AllEthashProtocolChanges.ChainID)

	t.Run("value exceeding balance is rejected even though the tx is gas-free", func(t *testing.T) {
		statedb := newTestStateWithBalance(t, from, balance)
		tx := buildRevealTx(from, nonMerchant, overspend, 1)

		err := ValidateTransactionWithState(tx, signer, noopOptsWithState(statedb))
		if err == nil {
			t.Fatalf("expected ValidateTransactionWithState to reject a gas-free tx whose VALUE exceeds the sender's balance, but it was accepted — this is exactly the bug that let a doomed tx sit in the pool and silently vanish")
		}
		t.Logf("✓ correctly rejected: %v", err)
	})

	t.Run("value within balance is accepted for a gas-free (non-merchant) send", func(t *testing.T) {
		statedb := newTestStateWithBalance(t, from, balance)
		affordable := big.NewInt(0).Div(balance, big.NewInt(2))
		tx := buildRevealTx(from, nonMerchant, affordable, 1)

		if err := ValidateTransactionWithState(tx, signer, noopOptsWithState(statedb)); err != nil {
			t.Fatalf("expected an affordable gas-free send to be accepted, got: %v", err)
		}
		t.Logf("✓ affordable gas-free send correctly accepted")
	})

	t.Run("HashCommitTx (always gas-free, zero value) is unaffected", func(t *testing.T) {
		statedb := newTestStateWithBalance(t, from, big.NewInt(0)) // zero balance
		inner := &types.HashCommitTx{
			ChainID:    params.AllEthashProtocolChanges.ChainID,
			From:       from,
			Nonce:      0,
			HashCommit: common.Hash{},
			Gas:        100_000,
			GasFeeCap:  big.NewInt(1_000_000),
			GasTipCap:  big.NewInt(1),
		}
		tx := types.NewTx(inner)

		if err := ValidateTransactionWithState(tx, signer, noopOptsWithState(statedb)); err != nil {
			t.Fatalf("expected a zero-balance CommitTx to still be accepted (always gas-free, no value), got: %v", err)
		}
		t.Logf("✓ zero-balance CommitTx still accepted, unaffected by the fix")
	})

	t.Run("sanity: core.IsGasFreeHashTx agrees this recipient is gas-free", func(t *testing.T) {
		statedb := newTestStateWithBalance(t, from, balance)
		msg := &core.Message{IsHashRevealTx: true, To: &nonMerchant}
		if !core.IsGasFreeHashTx(msg, statedb) {
			t.Fatalf("expected a send to a non-merchant address to be gas-free")
		}
	})
}
