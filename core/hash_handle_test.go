// Copyright 2026 The op-geth Authors.
// Hash-Only L2 — regression test for HandleRegistry cross-block persistence
// SPDX-License-Identifier: LGPL-2.1-or-later

package core

// TestHandleRegistryPersistsAcrossBlocks guards against a latent bug found
// while building MerchantRegistry (a sibling "virtual predeploy" with the
// same no-genesis-allocation pattern): HandleRegistryAddress has no genesis
// alloc, so it starts as an EIP161-"empty" account (nonce=0, balance=0, no
// code). Without a permanent non-empty marker, Finalise(deleteEmptyObjects=
// true) deletes the account — and any storage just written to it — at the
// end of the very same block, silently discarding the registration. This
// test registers a username, inserts TWO further blocks (to also rule out
// any single-block-only artifact), and confirms the mapping still resolves.

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/params"
)

func TestHandleRegistryPersistsAcrossBlocks(t *testing.T) {
	ota := newOTAFixture(0x77)
	genesis := genesisWithOTA(ota, big.NewInt(0), nil)

	db := rawdb.NewMemoryDatabase()
	blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer blockchain.Stop()

	var name [32]byte
	copy(name[:], "alice")
	registerTx := buildHashRevealTxWithData(
		params.AllEthashProtocolChanges.ChainID, ota.addr, 0, HandleRegistryAddress, big.NewInt(0), name[:], ota.preImage,
	)

	// Block 1: registration. Blocks 2-3: unrelated empty blocks, to prove the
	// registration isn't merely surviving inside the same block's journal.
	_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 3, func(i int, b *BlockGen) {
		if i == 0 {
			b.AddTx(registerTx)
		}
	})
	n, err := blockchain.InsertChain(allBlocks)
	if err != nil {
		t.Fatalf("InsertChain: %v", err)
	}
	if n != 3 {
		t.Fatalf("expected 3 blocks, got %d", n)
	}

	stateDB, err := blockchain.State()
	if err != nil {
		t.Fatalf("blockchain.State: %v", err)
	}
	hs := NewHandleRegistryState(stateDB)

	if got := hs.AddressOf(name); got != ota.addr {
		t.Fatalf("AddressOf(alice) after 3 blocks: got %s, want %s — registration did not persist (EIP161 empty-account deletion)", got.Hex(), ota.addr.Hex())
	}
	if got := hs.NameOf(ota.addr); got != name {
		t.Errorf("NameOf(ota): got %q, want %q", got, name)
	}
	if !stateDB.Exist(HandleRegistryAddress) {
		t.Errorf("HandleRegistryAddress account no longer exists in state")
	}
	if nonce := stateDB.GetNonce(HandleRegistryAddress); nonce == 0 {
		t.Errorf("HandleRegistryAddress nonce still 0 — not protected from future empty-account deletion")
	}

	t.Logf("✓ username registration persisted across 3 block finalizations")
}

// TestHandleRegistryNameCollisionAcrossBlocks registers a name in block 1,
// then a second OTA attempts to register the SAME name in block 2 — this
// must be rejected (name stays with the first owner), confirming the
// nonce-bump fix doesn't interfere with existing collision semantics.
func TestHandleRegistryNameCollisionAcrossBlocks(t *testing.T) {
	otaA := newOTAFixture(0x78)
	otaB := newOTAFixture(0x79)
	genesis := genesisWithOTA(otaA, big.NewInt(0), GenesisAlloc{
		otaB.addr: {Balance: big.NewInt(0)},
	})
	// genesisWithOTA only seeds NullifierTree for the first OTA — seed otaB's
	// chain manually into the same alloc.
	genesis.Alloc[NullifierTreeAddress] = GenesisAccount{
		Nonce: 1,
		Storage: mergeStorage(
			hashE2EGenesisStorage(otaA.addr, otaA.commitment, 1),
			hashE2EGenesisStorage(otaB.addr, otaB.commitment, 1),
		),
	}

	db := rawdb.NewMemoryDatabase()
	blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer blockchain.Stop()

	var name [32]byte
	copy(name[:], "shared-name")

	registerA := buildHashRevealTxWithData(params.AllEthashProtocolChanges.ChainID, otaA.addr, 0, HandleRegistryAddress, big.NewInt(0), name[:], otaA.preImage)
	registerB := buildHashRevealTxWithData(params.AllEthashProtocolChanges.ChainID, otaB.addr, 0, HandleRegistryAddress, big.NewInt(0), name[:], otaB.preImage)

	_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 2, func(i int, b *BlockGen) {
		switch i {
		case 0:
			b.AddTx(registerA)
		case 1:
			b.AddTx(registerB) // otaA still owns "shared-name" — expect this to be rejected by hashRevealPostExec's Register (returns false, no state change), not panic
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
	hs := NewHandleRegistryState(stateDB)
	if got := hs.AddressOf(name); got != otaA.addr {
		t.Errorf("name still owned by otaA as expected: got %s, want %s", got.Hex(), otaA.addr.Hex())
	}
	t.Logf("✓ name-collision path unaffected by the nonce-bump fix")
}

func mergeStorage(maps ...map[common.Hash]common.Hash) map[common.Hash]common.Hash {
	out := map[common.Hash]common.Hash{}
	for _, m := range maps {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}
