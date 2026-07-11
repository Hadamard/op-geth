// Copyright 2026 The op-geth Authors.
// Hash-Only L2 — regression test for the OTA-delete deadlock fix
// SPDX-License-Identifier: LGPL-2.1-or-later

package core

// TestOTADeleteNeverRevealed reproduces the scenario reported as a permanent
// UI deadlock: an OTA that was registered on-chain (e.g. via a StealthPool
// deposit, which sets commitmentOf/lastReveal/chainDepth directly) but has
// never sent an outgoing HashRevealTx, so CreationTimestamp (NullifierTree
// slot 76) is still zero.
//
// Before the fix, hashRevealPreCheck rejected any RevealTx to
// OTADeleteAddress when CreationTimestamp == 0 — but CreationTimestamp can
// only ever be set by a successful RevealTx, so the delete-reveal itself was
// permanently unable to satisfy the check it was being judged against. This
// test sends exactly that reveal and asserts it now succeeds immediately
// (no history to protect => no cooldown to wait out).

import (
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/params"
)

func TestOTADeleteNeverRevealed(t *testing.T) {
	const chainLen = uint32(1)

	var spendSK [32]byte
	spendSK[31] = 0x99
	var r [32]byte
	r[31] = 0x11

	domainOTASpend := hashE2EKeccak([]byte("OP_OTA_SPEND_v1"))
	otaSpendSK := [32]byte(hashE2EKeccak(domainOTASpend[:], spendSK[:], r[:]))

	chain := make([][32]byte, chainLen+1)
	chain[0] = otaSpendSK
	for i := uint32(1); i <= chainLen; i++ {
		chain[i] = [32]byte(hashE2EKeccak(chain[i-1][:]))
	}
	commitment := chain[chainLen]
	otaAddr := hashE2EDeriveOTAAddress(commitment)

	initialBalance := new(big.Int).Mul(big.NewInt(1e9), big.NewInt(1e9)) // 1 ETH

	genesis := &Genesis{
		Config:  params.AllEthashProtocolChanges,
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc: GenesisAlloc{
			otaAddr: {Balance: initialBalance},
			NullifierTreeAddress: {
				Nonce: 1,
				// Registered (commitmentOf/lastReveal/chainDepth set), but
				// slot 76 (CreationTimestamp) is deliberately left at its
				// zero default — this OTA has never sent a RevealTx.
				Storage: hashE2EGenesisStorage(otaAddr, commitment, chainLen),
			},
		},
	}

	db := rawdb.NewMemoryDatabase()
	blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer blockchain.Stop()

	// Sanity check: confirm the precondition (created == 0) before the reveal.
	preState, err := blockchain.State()
	if err != nil {
		t.Fatalf("blockchain.State (pre): %v", err)
	}
	if got := NewNullifierState(preState).CreationTimestamp(otaAddr); got != 0 {
		t.Fatalf("precondition failed: CreationTimestamp = %d, want 0", got)
	}

	preImage := chain[0] // step 1 of 1: reveals chain[chainLen-1] = chain[0]
	tx := buildHashRevealTx(
		params.AllEthashProtocolChanges.ChainID,
		otaAddr,
		0, // nonce
		OTADeleteAddress,
		big.NewInt(0),
		preImage,
	)

	_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		b.AddTx(tx)
	})

	n, err := blockchain.InsertChain(allBlocks)
	if err != nil {
		t.Fatalf("InsertChain failed — delete-reveal for a never-revealed OTA was rejected (this is the deadlock bug): %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 block inserted, got %d", n)
	}

	postState, err := blockchain.State()
	if err != nil {
		t.Fatalf("blockchain.State (post): %v", err)
	}
	ns := NewNullifierState(postState)

	if depth := ns.ChainDepth(otaAddr); depth != 0 {
		t.Errorf("chainDepth after delete-reveal: got %d, want 0 (exhausted)", depth)
	}
	if ts := ns.CreationTimestamp(otaAddr); ts == 0 {
		t.Errorf("CreationTimestamp: still 0 after a successful reveal — hashRevealPostExec should have set it")
	}

	t.Logf("✓ Delete-reveal for a never-revealed OTA succeeded immediately (no deadlock)")
}

// TestOTADeleteStillCooldownsUsedOTA is the inverse check: an OTA that HAS
// prior activity (CreationTimestamp != 0, set less than 1h ago) must still be
// rejected. This guards against the fix accidentally removing the cooldown
// entirely instead of just the created==0 special case.
func TestOTADeleteStillCooldownsUsedOTA(t *testing.T) {
	const chainLen = uint32(2)

	var spendSK [32]byte
	spendSK[31] = 0xaa
	var r [32]byte
	r[31] = 0x22

	domainOTASpend := hashE2EKeccak([]byte("OP_OTA_SPEND_v1"))
	otaSpendSK := [32]byte(hashE2EKeccak(domainOTASpend[:], spendSK[:], r[:]))

	chain := make([][32]byte, chainLen+1)
	chain[0] = otaSpendSK
	for i := uint32(1); i <= chainLen; i++ {
		chain[i] = [32]byte(hashE2EKeccak(chain[i-1][:]))
	}
	commitment := chain[chainLen]
	otaAddr := hashE2EDeriveOTAAddress(commitment)

	initialBalance := new(big.Int).Mul(big.NewInt(1e9), big.NewInt(1e9))
	recipient := common.HexToAddress("0x000000000000000000000000000000000000dead")

	genesis := &Genesis{
		Config:  params.AllEthashProtocolChanges,
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc: GenesisAlloc{
			otaAddr: {Balance: initialBalance},
			NullifierTreeAddress: {
				Nonce:   1,
				Storage: hashE2EGenesisStorage(otaAddr, commitment, chainLen),
			},
		},
	}

	db := rawdb.NewMemoryDatabase()
	blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer blockchain.Stop()

	// Block 1: a normal spend (not to OTADeleteAddress) — sets CreationTimestamp
	// to this block's timestamp (test chain timestamps advance ~10s/block).
	preImage1 := chain[1]
	spendTx := buildHashRevealTx(
		params.AllEthashProtocolChanges.ChainID,
		otaAddr, 0, recipient, big.NewInt(1000), preImage1,
	)

	// Block 2: immediately try to delete — must still be rejected, since
	// CreationTimestamp was just set and 1h has not elapsed.
	preImage2 := chain[0]
	deleteTx := buildHashRevealTx(
		params.AllEthashProtocolChanges.ChainID,
		otaAddr, 1, OTADeleteAddress, big.NewInt(0), preImage2,
	)

	// BlockGen.AddTx panics (rather than returning an error) when a tx is
	// rejected during block construction, so the expected-rejection of
	// deleteTx must be caught locally inside the generator callback.
	var rejectPanic any
	_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 2, func(i int, b *BlockGen) {
		if i == 0 {
			b.AddTx(spendTx)
			return
		}
		func() {
			defer func() { rejectPanic = recover() }()
			b.AddTx(deleteTx)
		}()
	})

	if rejectPanic == nil {
		t.Fatalf("expected the delete-reveal to be rejected (OTATooYoung) for a recently-used OTA, but it was accepted — cooldown was not enforced")
	}
	if msg, ok := rejectPanic.(error); ok {
		if got := msg.Error(); !strings.Contains(got, "1 hour") {
			t.Fatalf("rejection did not mention the expected cooldown error, got: %v", got)
		}
	}

	n, err := blockchain.InsertChain(allBlocks)
	if err != nil {
		t.Fatalf("InsertChain: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 blocks (spend + the deliberately-empty second block), got %d", n)
	}

	postState, err := blockchain.State()
	if err != nil {
		t.Fatalf("blockchain.State: %v", err)
	}
	if depth := NewNullifierState(postState).ChainDepth(otaAddr); depth != 1 {
		t.Errorf("chainDepth: got %d, want 1 (delete must NOT have gone through)", depth)
	}

	t.Logf("✓ Delete-reveal for a recently-used OTA is still correctly rejected: %v", rejectPanic)
}
