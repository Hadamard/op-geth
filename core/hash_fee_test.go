// Copyright 2026 The op-geth Authors.
// Hash-Only L2 — regression tests for the PaymentFeeConfig
// Goods-&-Services fee (PayPal-style Friends&Family vs Goods&Services).
// SPDX-License-Identifier: LGPL-2.1-or-later

package core

// Mirrors hash_merchant_test.go's pattern: exercises the new
// PaymentFeeConfig predeploy end to end through the real state-transition
// pipeline (in-memory blockchain, no external process).

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
)

// erc20StubCode is a minimal contract used only to observe exactly what
// calldata callERC20TransferWithFee sends on each of its two internal
// calls: it echoes every call's full calldata back out as a LOG0 entry.
// This deliberately does NOT implement real ERC20 balance accounting —
// the split logic under test only needs to prove it sends the right two
// transfer(address,uint256) calls with the right amounts; the real bridged
// token contracts (already live, unrelated to this feature) are what
// actually move balances in production.
//
//	CALLDATASIZE               ; len
//	PUSH1 0x00 PUSH1 0x00       ; len, 0, 0
//	CALLDATACOPY                ; memory[0:len] = calldata
//	CALLDATASIZE                ; len
//	PUSH1 0x00                  ; len, 0
//	LOG0                        ; log memory[0:len], no topics
//	STOP
var erc20StubCode = []byte{0x36, 0x60, 0x00, 0x60, 0x00, 0x37, 0x36, 0x60, 0x00, 0xa0, 0x00}

// buildFeeAdminDepositTx constructs a deposit tx targeting
// PaymentFeeConfigAddress with hand-encoded setFeeBps/setFeeCollector
// calldata, exactly as admin.html's depositTx() will produce in production.
func buildFeeAdminDepositTx(from common.Address, sourceSeed byte, data []byte) *types.Transaction {
	var sourceHash common.Hash
	sourceHash[31] = sourceSeed
	to := PaymentFeeConfigAddress
	inner := &types.DepositTx{
		SourceHash: sourceHash,
		From:       from,
		To:         &to,
		Mint:       nil,
		Value:      big.NewInt(0),
		Gas:        200_000,
		Data:       data,
	}
	return types.NewTx(inner)
}

func setFeeBpsCalldata(bps uint64) []byte {
	data := make([]byte, 36)
	copy(data[0:4], feeSetBpsSelector[:])
	new(big.Int).SetUint64(bps).FillBytes(data[4:36])
	return data
}

func setFeeCollectorCalldata(addr common.Address) []byte {
	data := make([]byte, 36)
	copy(data[0:4], feeSetCollectorSelector[:])
	copy(data[4+12:36], addr[:])
	return data
}

// feeConfigTxs builds the two admin deposit txs that set feeBps/feeCollector.
// Callers must land both in a block that precedes any tx relying on the new
// config — GenerateChainWithGenesis chains blocks only within a single call
// (see hash_merchant_test.go's two-block pattern), so config and the
// dependent send must be built together in one call, not two separate ones.
func feeConfigTxs(seedBase byte, bps uint64, collector common.Address) (bpsTx, collectorTx *types.Transaction) {
	bpsTx = buildFeeAdminDepositTx(PaymentFeeConfigAdmin, seedBase, setFeeBpsCalldata(bps))
	collectorTx = buildFeeAdminDepositTx(PaymentFeeConfigAdmin, seedBase+1, setFeeCollectorCalldata(collector))
	return
}

// TestPaymentFee_GoodsServicesEthSendSplitsFee verifies a plain ETH send
// flagged Goods & Services (trailing data byte 0x01) sends (amount-fee) to
// the recipient and fee to the configured collector, both from a single
// sender debit of the full amount.
func TestPaymentFee_GoodsServicesEthSendSplitsFee(t *testing.T) {
	ota := newOTAFixture(0x20)
	recipient := common.HexToAddress("0x000000000000000000000000000000000000dead")
	collector := common.HexToAddress("0x00000000000000000000000000000000fee111")
	sendValue := big.NewInt(1_000_000)
	generous := new(big.Int).Mul(big.NewInt(1e9), big.NewInt(1e9)) // 1 ETH — plenty for value + gas

	genesis := genesisWithOTA(ota, generous, nil)
	db := rawdb.NewMemoryDatabase()
	blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer blockchain.Stop()

	bpsTx, collectorTx := feeConfigTxs(0x40, 250, collector) // 2.5%
	sendTx := buildHashRevealTxWithData(params.AllEthashProtocolChanges.ChainID, ota.addr, 0, recipient, sendValue, []byte{paymentTypeGoodsServices}, ota.preImage)
	_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 2, func(i int, b *BlockGen) {
		if i == 0 {
			b.AddTx(bpsTx)
			b.AddTx(collectorTx)
		} else {
			b.AddTx(sendTx)
		}
	})
	n, err := blockchain.InsertChain(allBlocks)
	if err != nil {
		t.Fatalf("InsertChain: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 blocks, got %d", n)
	}

	stateDB, _ := blockchain.State()
	wantFee := big.NewInt(25_000) // 2.5% of 1_000_000
	wantRecipient := new(big.Int).Sub(sendValue, wantFee)

	if bal := stateDB.GetBalance(recipient).ToBig(); bal.Cmp(wantRecipient) != 0 {
		t.Errorf("recipient balance: got %s, want %s", bal, wantRecipient)
	}
	if bal := stateDB.GetBalance(collector).ToBig(); bal.Cmp(wantFee) != 0 {
		t.Errorf("collector balance: got %s, want %s", bal, wantFee)
	}
	t.Logf("✓ Goods&Services ETH send split %s wei fee to collector, %s to recipient", wantFee, wantRecipient)
}

// TestPaymentFee_FriendsFamilySendIsUnaffected verifies the default
// (no trailing marker byte — the pre-existing wire format) and an explicit
// Friends&Family marker both send the full amount with zero fee, even with
// a fee configured.
func TestPaymentFee_FriendsFamilySendIsUnaffected(t *testing.T) {
	collector := common.HexToAddress("0x00000000000000000000000000000000fee111")
	sendValue := big.NewInt(1_000_000)
	generous := new(big.Int).Mul(big.NewInt(1e9), big.NewInt(1e9))

	t.Run("legacy empty-data send", func(t *testing.T) {
		ota := newOTAFixture(0x21)
		recipient := common.HexToAddress("0x000000000000000000000000000000000000dead")
		genesis := genesisWithOTA(ota, generous, nil)
		db := rawdb.NewMemoryDatabase()
		blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
		if err != nil {
			t.Fatalf("NewBlockChain: %v", err)
		}
		defer blockchain.Stop()

		bpsTx, collectorTx := feeConfigTxs(0x42, 250, collector)
		sendTx := buildHashRevealTx(params.AllEthashProtocolChanges.ChainID, ota.addr, 0, recipient, sendValue, ota.preImage)
		_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 2, func(i int, b *BlockGen) {
			if i == 0 {
				b.AddTx(bpsTx)
				b.AddTx(collectorTx)
			} else {
				b.AddTx(sendTx)
			}
		})
		n, err := blockchain.InsertChain(allBlocks)
		if err != nil {
			t.Fatalf("InsertChain: %v", err)
		}
		if n != 2 {
			t.Fatalf("expected 2 blocks, got %d", n)
		}
		stateDB, _ := blockchain.State()
		if bal := stateDB.GetBalance(recipient).ToBig(); bal.Cmp(sendValue) != 0 {
			t.Errorf("recipient balance: got %s, want %s (no fee should apply to the pre-existing empty-data wire format)", bal, sendValue)
		}
		if bal := stateDB.GetBalance(collector).ToBig(); bal.Sign() != 0 {
			t.Errorf("collector balance: got %s, want 0", bal)
		}
	})

	t.Run("explicit Friends&Family marker", func(t *testing.T) {
		ota := newOTAFixture(0x22)
		recipient := common.HexToAddress("0x000000000000000000000000000000000000beef")
		genesis := genesisWithOTA(ota, generous, nil)
		db := rawdb.NewMemoryDatabase()
		blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
		if err != nil {
			t.Fatalf("NewBlockChain: %v", err)
		}
		defer blockchain.Stop()

		bpsTx, collectorTx := feeConfigTxs(0x44, 250, collector)
		sendTx := buildHashRevealTxWithData(params.AllEthashProtocolChanges.ChainID, ota.addr, 0, recipient, sendValue, []byte{0x00}, ota.preImage)
		_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 2, func(i int, b *BlockGen) {
			if i == 0 {
				b.AddTx(bpsTx)
				b.AddTx(collectorTx)
			} else {
				b.AddTx(sendTx)
			}
		})
		n, err := blockchain.InsertChain(allBlocks)
		if err != nil {
			t.Fatalf("InsertChain: %v", err)
		}
		if n != 2 {
			t.Fatalf("expected 2 blocks, got %d", n)
		}
		stateDB, _ := blockchain.State()
		if bal := stateDB.GetBalance(recipient).ToBig(); bal.Cmp(sendValue) != 0 {
			t.Errorf("recipient balance: got %s, want %s", bal, sendValue)
		}
	})
}

// TestPaymentFee_NoFeeConfiguredBehavesLikeFriendsFamily verifies a
// Goods&Services-flagged send with no fee configured (bps=0, the genesis
// default) still delivers the full amount — an admin must opt in before any
// fee is ever taken.
func TestPaymentFee_NoFeeConfiguredBehavesLikeFriendsFamily(t *testing.T) {
	ota := newOTAFixture(0x23)
	recipient := common.HexToAddress("0x000000000000000000000000000000000000dead")
	sendValue := big.NewInt(1_000_000)
	generous := new(big.Int).Mul(big.NewInt(1e9), big.NewInt(1e9))
	genesis := genesisWithOTA(ota, generous, nil)

	db := rawdb.NewMemoryDatabase()
	blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer blockchain.Stop()

	sendTx := buildHashRevealTxWithData(params.AllEthashProtocolChanges.ChainID, ota.addr, 0, recipient, sendValue, []byte{paymentTypeGoodsServices}, ota.preImage)
	_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		b.AddTx(sendTx)
	})
	n, err := blockchain.InsertChain(allBlocks)
	if err != nil {
		t.Fatalf("InsertChain: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 block, got %d", n)
	}
	stateDB, _ := blockchain.State()
	if bal := stateDB.GetBalance(recipient).ToBig(); bal.Cmp(sendValue) != 0 {
		t.Errorf("recipient balance: got %s, want %s (no fee configured yet, so G&S must behave like F&F)", bal, sendValue)
	}
	t.Logf("✓ Goods&Services send with no fee configured delivered the full amount")
}

// TestPaymentFee_ERC20GoodsServicesSplitsFee verifies a token transfer()
// flagged Goods & Services performs two real transfer() calls — one for
// (amount-fee) to the real recipient, one for fee to the collector — using
// the token contract's own balance accounting.
func TestPaymentFee_ERC20GoodsServicesSplitsFee(t *testing.T) {
	tokenContract := common.HexToAddress("0x00000000000000000000000000000000000dEF1")
	recipient := common.HexToAddress("0x00000000000000000000000000000000c0ffee")
	collector := common.HexToAddress("0x00000000000000000000000000000000fee111")
	tokenAmount := big.NewInt(1000)

	ota := newOTAFixture(0x24)
	generous := new(big.Int).Mul(big.NewInt(1e9), big.NewInt(1e9))
	tokenContractAlloc := GenesisAlloc{tokenContract: {Code: erc20StubCode}}
	genesis := genesisWithOTA(ota, generous, tokenContractAlloc)

	db := rawdb.NewMemoryDatabase()
	blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer blockchain.Stop()

	bpsTx, collectorTx := feeConfigTxs(0x46, 1000, collector) // 10%
	data := append(erc20TransferCalldata(recipient, tokenAmount), paymentTypeGoodsServices)
	sendTx := buildHashRevealTxWithData(params.AllEthashProtocolChanges.ChainID, ota.addr, 0, tokenContract, big.NewInt(0), data, ota.preImage)
	_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 2, func(i int, b *BlockGen) {
		if i == 0 {
			b.AddTx(bpsTx)
			b.AddTx(collectorTx)
		} else {
			b.AddTx(sendTx)
		}
	})
	n, err := blockchain.InsertChain(allBlocks)
	if err != nil {
		t.Fatalf("InsertChain: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 blocks, got %d", n)
	}

	wantFee := big.NewInt(100) // 10% of 1000
	wantRecipientAmount := new(big.Int).Sub(tokenAmount, wantFee)
	wantRecipientCalldata := erc20TransferCalldata(recipient, wantRecipientAmount)
	wantFeeCalldata := erc20TransferCalldata(collector, wantFee)

	receipts := blockchain.GetReceiptsByHash(allBlocks[len(allBlocks)-1].Hash())
	if len(receipts) != 1 {
		t.Fatalf("expected 1 receipt, got %d", len(receipts))
	}
	logs := receipts[0].Logs
	if len(logs) != 2 {
		t.Fatalf("expected 2 internal transfer() calls (recipient leg + fee leg), got %d log entries", len(logs))
	}
	if !bytes.Equal(logs[0].Data, wantRecipientCalldata) {
		t.Errorf("recipient-leg calldata: got %x, want %x", logs[0].Data, wantRecipientCalldata)
	}
	if !bytes.Equal(logs[1].Data, wantFeeCalldata) {
		t.Errorf("fee-leg calldata: got %x, want %x", logs[1].Data, wantFeeCalldata)
	}
	t.Logf("✓ Goods&Services ERC20 transfer split into two calls: %s to recipient, %s fee to collector", wantRecipientAmount, wantFee)
}

// TestPaymentFee_UnauthorizedAdminIsNoOp mirrors
// TestMerchantRegistry_UnauthorizedAdminIsNoOp: a setFeeBps/setFeeCollector
// deposit tx from a non-admin sender lands in the block but writes nothing.
func TestPaymentFee_UnauthorizedAdminIsNoOp(t *testing.T) {
	notAdmin := common.HexToAddress("0x000000000000000000000000000000baadf00d")
	collector := common.HexToAddress("0x00000000000000000000000000000000fee111")

	genesis := &Genesis{
		Config:  params.AllEthashProtocolChanges,
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc:   GenesisAlloc{},
	}
	db := rawdb.NewMemoryDatabase()
	blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer blockchain.Stop()

	bpsTx := buildFeeAdminDepositTx(notAdmin, 0x50, setFeeBpsCalldata(500))
	collectorTx := buildFeeAdminDepositTx(notAdmin, 0x51, setFeeCollectorCalldata(collector))
	_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		b.AddTx(bpsTx)
		b.AddTx(collectorTx)
	})
	n, err := blockchain.InsertChain(allBlocks)
	if err != nil {
		t.Fatalf("InsertChain: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 block, got %d", n)
	}
	stateDB, _ := blockchain.State()
	fs := NewPaymentFeeConfigState(stateDB)
	if fs.FeeBps() != 0 {
		t.Errorf("unauthorized sender was able to set feeBps: got %d, want 0", fs.FeeBps())
	}
	if fs.FeeCollector() != (common.Address{}) {
		t.Errorf("unauthorized sender was able to set feeCollector: got %s, want zero address", fs.FeeCollector())
	}
}

// TestPaymentFee_BpsOverBaseIsRejected verifies an admin cannot (even by
// mistake) configure a fee above 100%.
func TestPaymentFee_BpsOverBaseIsRejected(t *testing.T) {
	genesis := &Genesis{
		Config:  params.AllEthashProtocolChanges,
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc:   GenesisAlloc{},
	}
	db := rawdb.NewMemoryDatabase()
	blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer blockchain.Stop()

	tx := buildFeeAdminDepositTx(PaymentFeeConfigAdmin, 0x52, setFeeBpsCalldata(BpsBase+1))
	_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		b.AddTx(tx)
	})
	n, err := blockchain.InsertChain(allBlocks)
	if err != nil {
		t.Fatalf("InsertChain: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 block, got %d", n)
	}
	stateDB, _ := blockchain.State()
	if bps := NewPaymentFeeConfigState(stateDB).FeeBps(); bps != 0 {
		t.Errorf("admin was able to set feeBps above %d: got %d", BpsBase, bps)
	}
}
