// Copyright 2026 The op-geth Authors.
// Hash-Only L2 — regression tests for merchant-gated gas exemption
// SPDX-License-Identifier: LGPL-2.1-or-later

package core

// These tests exercise the new MerchantRegistry predeploy end to end through
// the real state-transition pipeline (in-memory blockchain, no external
// process) — mirroring the existing hash_e2e_test.go / hash_ota_delete_*
// pattern. They directly reproduce the bug that motivated this feature
// (a zero-ETH OTA failing to send) and prove the fix, plus the safety
// properties called out during planning: ERC20-recipient decoding, admin
// authorization, and system predeploys never becoming "merchants".

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
)

// buildMerchantAdminDepositTx constructs a deposit tx targeting
// MerchantRegistryAddress with hand-encoded register/remove calldata,
// exactly as admin.html's depositTx() will produce in production.
func buildMerchantAdminDepositTx(from common.Address, sourceSeed byte, data []byte) *types.Transaction {
	var sourceHash common.Hash
	sourceHash[31] = sourceSeed
	to := MerchantRegistryAddress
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

func merchantRegisterCalldata(addr common.Address, name string) []byte {
	data := make([]byte, 68)
	copy(data[0:4], merchantRegisterSelector[:])
	copy(data[4+12:4+32], addr[:])
	copy(data[36:68], name) // right-padded with zeros
	return data
}

func merchantRemoveCalldata(addr common.Address) []byte {
	data := make([]byte, 36)
	copy(data[0:4], merchantRemoveSelector[:])
	copy(data[4+12:4+32], addr[:])
	return data
}

func erc20TransferCalldata(recipient common.Address, amount *big.Int) []byte {
	data := make([]byte, 68)
	copy(data[0:4], erc20TransferSelector[:])
	copy(data[4+12:4+32], recipient[:])
	amtBytes := amount.Bytes()
	copy(data[68-len(amtBytes):68], amtBytes)
	return data
}

// buildHashRevealTxWithData is buildHashRevealTx (hash_e2e_test.go) extended
// with a Data field — needed for the ERC20-transfer-shaped test, since Data
// is included in txDigest (and therefore the nullifier).
func buildHashRevealTxWithData(
	chainID *big.Int,
	from common.Address,
	nonce uint64,
	to common.Address,
	value *big.Int,
	data []byte,
	preImage [32]byte,
) *types.Transaction {
	domainNullifier := hashE2EKeccak([]byte("OP_NULLIFIER_v1"))

	inner := &types.HashRevealTx{
		ChainID:   chainID,
		From:      from,
		Nonce:     nonce,
		To:        &to,
		Value:     value,
		Gas:       100_000,
		GasFeeCap: big.NewInt(params.InitialBaseFee * 2),
		GasTipCap: big.NewInt(1),
		Data:      data,
		PreImage:  common.Hash(preImage),
	}

	txDigest := inner.TxDigest()
	var nonceBuf [8]byte
	nonceBuf[7] = byte(nonce)
	nullifier := hashE2EKeccak(domainNullifier[:], preImage[:], nonceBuf[:], txDigest[:])
	inner.Nullifier = nullifier

	return types.NewTx(inner)
}

// otaFixture derives a fresh, deterministic OTA (single-step hash-chain) from
// a seed byte, so each subtest gets an independent address/commitment.
type otaFixture struct {
	addr       common.Address
	commitment [32]byte
	preImage   [32]byte // chain[0], the only preimage needed for a chainLen=1 OTA
}

func newOTAFixture(seed byte) otaFixture {
	var spendSK [32]byte
	spendSK[31] = seed
	var r [32]byte
	r[31] = seed ^ 0x5A
	domainOTASpend := hashE2EKeccak([]byte("OP_OTA_SPEND_v1"))
	chain0 := [32]byte(hashE2EKeccak(domainOTASpend[:], spendSK[:], r[:]))
	commitment := [32]byte(hashE2EKeccak(chain0[:]))
	return otaFixture{
		addr:       hashE2EDeriveOTAAddress(commitment),
		commitment: commitment,
		preImage:   chain0,
	}
}

func genesisWithOTA(ota otaFixture, balance *big.Int, extraAlloc GenesisAlloc) *Genesis {
	alloc := GenesisAlloc{
		ota.addr: {Balance: balance},
		NullifierTreeAddress: {
			Nonce:   1,
			Storage: hashE2EGenesisStorage(ota.addr, ota.commitment, 1),
		},
	}
	for addr, acc := range extraAlloc {
		alloc[addr] = acc
	}
	return &Genesis{
		Config:  params.AllEthashProtocolChanges,
		BaseFee: big.NewInt(params.InitialBaseFee),
		Alloc:   alloc,
	}
}

// TestMerchantRegistry_NonMerchantSendIsGasFree reproduces the exact bug that
// motivated this feature: an OTA with ONLY enough ETH to cover the value it's
// sending (zero spare for gas) sending to an ordinary, non-merchant recipient.
// Before this feature this would fail with "insufficient funds for gas". It
// must now succeed with zero gas deducted.
func TestMerchantRegistry_NonMerchantSendIsGasFree(t *testing.T) {
	ota := newOTAFixture(0x01)
	recipient := common.HexToAddress("0x000000000000000000000000000000000000dead")
	sendValue := big.NewInt(1000)

	genesis := genesisWithOTA(ota, new(big.Int).Set(sendValue), nil) // exactly sendValue, 0 spare

	db := rawdb.NewMemoryDatabase()
	blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer blockchain.Stop()

	tx := buildHashRevealTx(params.AllEthashProtocolChanges.ChainID, ota.addr, 0, recipient, sendValue, ota.preImage)

	_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		b.AddTx(tx)
	})
	n, err := blockchain.InsertChain(allBlocks)
	if err != nil {
		t.Fatalf("InsertChain failed — a zero-spare-ETH OTA could not send to a non-merchant recipient (the bug this feature fixes): %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 block inserted, got %d", n)
	}

	stateDB, _ := blockchain.State()
	if bal := stateDB.GetBalance(ota.addr).ToBig(); bal.Sign() != 0 {
		t.Errorf("sender balance after gas-free send: got %s, want 0 (no gas should have been deducted)", bal)
	}
	if bal := stateDB.GetBalance(recipient).ToBig(); bal.Cmp(sendValue) != 0 {
		t.Errorf("recipient balance: got %s, want %s", bal, sendValue)
	}
	t.Logf("✓ zero-spare-ETH OTA sent %s wei to a non-merchant recipient gas-free", sendValue)
}

// TestMerchantRegistry_RegisterThenMerchantSendCostsGas registers a merchant
// via an admin deposit tx, then verifies a send to that address from a
// zero-spare-ETH OTA is correctly REJECTED (merchants are not exempt), while
// a well-funded OTA sending to the same merchant succeeds but is charged
// real gas (balance drops by more than the sent value).
func TestMerchantRegistry_RegisterThenMerchantSendCostsGas(t *testing.T) {
	merchant := common.HexToAddress("0x00000000000000000000000000000000c0ffee")
	sendValue := big.NewInt(1000)

	t.Run("zero-spare-ETH OTA is rejected", func(t *testing.T) {
		ota := newOTAFixture(0x02)
		genesis := genesisWithOTA(ota, new(big.Int).Set(sendValue), nil)

		db := rawdb.NewMemoryDatabase()
		blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
		if err != nil {
			t.Fatalf("NewBlockChain: %v", err)
		}
		defer blockchain.Stop()

		registerTx := buildMerchantAdminDepositTx(MerchantRegistryAdmin, 0x01, merchantRegisterCalldata(merchant, "coffee shop"))
		sendTx := buildHashRevealTx(params.AllEthashProtocolChanges.ChainID, ota.addr, 0, merchant, sendValue, ota.preImage)

		var rejectPanic any
		_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 2, func(i int, b *BlockGen) {
			if i == 0 {
				b.AddTx(registerTx)
				return
			}
			func() {
				defer func() { rejectPanic = recover() }()
				b.AddTx(sendTx)
			}()
		})
		if rejectPanic == nil {
			t.Fatalf("expected the send to a registered merchant from a zero-spare-ETH OTA to be rejected for insufficient gas funds, but it was accepted")
		}
		n, err := blockchain.InsertChain(allBlocks)
		if err != nil {
			t.Fatalf("InsertChain: %v", err)
		}
		if n != 2 {
			t.Fatalf("expected 2 blocks (register + the deliberately-empty second block), got %d", n)
		}
		t.Logf("✓ zero-spare-ETH OTA correctly rejected sending to a registered merchant: %v", rejectPanic)
	})

	t.Run("well-funded OTA is charged real gas", func(t *testing.T) {
		ota := newOTAFixture(0x03)
		generous := new(big.Int).Mul(big.NewInt(1e9), big.NewInt(1e9)) // 1 ETH
		genesis := genesisWithOTA(ota, generous, nil)

		db := rawdb.NewMemoryDatabase()
		blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
		if err != nil {
			t.Fatalf("NewBlockChain: %v", err)
		}
		defer blockchain.Stop()

		registerTx := buildMerchantAdminDepositTx(MerchantRegistryAdmin, 0x02, merchantRegisterCalldata(merchant, "coffee shop"))
		sendTx := buildHashRevealTx(params.AllEthashProtocolChanges.ChainID, ota.addr, 0, merchant, sendValue, ota.preImage)

		_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 2, func(i int, b *BlockGen) {
			if i == 0 {
				b.AddTx(registerTx)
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
		if !NewMerchantRegistryState(stateDB).IsMerchant(merchant) {
			t.Fatalf("merchant registration did not take effect")
		}
		otaBalAfter := stateDB.GetBalance(ota.addr).ToBig()
		spent := new(big.Int).Sub(generous, otaBalAfter)
		if spent.Cmp(sendValue) <= 0 {
			t.Errorf("expected sender to be charged MORE than the sent value (value + real gas) when sending to a merchant; spent=%s sendValue=%s", spent, sendValue)
		}
		merchantBal := stateDB.GetBalance(merchant).ToBig()
		if merchantBal.Cmp(sendValue) != 0 {
			t.Errorf("merchant received balance: got %s, want %s", merchantBal, sendValue)
		}
		t.Logf("✓ well-funded OTA charged real gas sending to a merchant: spent %s wei (value %s + gas %s)", spent, sendValue, new(big.Int).Sub(spent, sendValue))
	})
}

// TestMerchantRegistry_ERC20RecipientIsDecoded verifies that for a
// transfer(address,uint256)-shaped RevealTx, the merchant check looks at the
// calldata-encoded recipient, not tx.To (the token contract) — a merchant
// hidden behind an ERC20 transfer must still be charged gas, and a
// non-merchant behind the same "to" token contract must stay free.
func TestMerchantRegistry_ERC20RecipientIsDecoded(t *testing.T) {
	tokenContract := common.HexToAddress("0x00000000000000000000000000000000000dEF1")
	merchant := common.HexToAddress("0x00000000000000000000000000000000c0ffee")
	nonMerchant := common.HexToAddress("0x0000000000000000000000000000000000babe")
	tokenAmount := big.NewInt(50)

	tokenContractAlloc := GenesisAlloc{tokenContract: {Code: []byte{0x00}}}

	t.Run("token transfer to merchant costs gas", func(t *testing.T) {
		ota := newOTAFixture(0x04)
		generous := new(big.Int).Mul(big.NewInt(1e9), big.NewInt(1e9))
		genesis := genesisWithOTA(ota, generous, tokenContractAlloc)

		db := rawdb.NewMemoryDatabase()
		blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
		if err != nil {
			t.Fatalf("NewBlockChain: %v", err)
		}
		defer blockchain.Stop()

		registerTx := buildMerchantAdminDepositTx(MerchantRegistryAdmin, 0x03, merchantRegisterCalldata(merchant, "token shop"))
		data := erc20TransferCalldata(merchant, tokenAmount)
		sendTx := buildHashRevealTxWithData(params.AllEthashProtocolChanges.ChainID, ota.addr, 0, tokenContract, big.NewInt(0), data, ota.preImage)

		_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 2, func(i int, b *BlockGen) {
			if i == 0 {
				b.AddTx(registerTx)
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
		otaBalAfter := stateDB.GetBalance(ota.addr).ToBig()
		if otaBalAfter.Cmp(generous) >= 0 {
			t.Errorf("expected gas to be deducted for a token transfer to a merchant recipient hidden behind calldata; balance unchanged")
		}
		t.Logf("✓ ERC20 transfer to a merchant (via calldata recipient) correctly charged gas")
	})

	t.Run("token transfer to non-merchant stays free", func(t *testing.T) {
		ota := newOTAFixture(0x05)
		sendValue := big.NewInt(0) // ETH value is 0 for a token transfer; OTA only needs to cover gas, which should be free
		genesis := genesisWithOTA(ota, big.NewInt(0), tokenContractAlloc)

		db := rawdb.NewMemoryDatabase()
		blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
		if err != nil {
			t.Fatalf("NewBlockChain: %v", err)
		}
		defer blockchain.Stop()

		data := erc20TransferCalldata(nonMerchant, tokenAmount)
		sendTx := buildHashRevealTxWithData(params.AllEthashProtocolChanges.ChainID, ota.addr, 0, tokenContract, sendValue, data, ota.preImage)

		_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
			b.AddTx(sendTx)
		})
		n, err := blockchain.InsertChain(allBlocks)
		if err != nil {
			t.Fatalf("InsertChain failed — a zero-ETH OTA could not send a token transfer to a non-merchant recipient: %v", err)
		}
		if n != 1 {
			t.Fatalf("expected 1 block, got %d", n)
		}
		t.Logf("✓ zero-ETH OTA sent a token transfer to a non-merchant (via calldata recipient) gas-free")
	})
}

// TestMerchantRegistry_FakeTransferCalldataCannotBypassMerchantFee reproduces
// the pre-fix bypass: a plain ETH send straight to a registered merchant's
// address, with calldata crafted to look like transfer(address,uint256)
// pointing at some other (non-merchant) address. Since the recipient (`to`)
// is a plain address with no code, the EVM ignores that calldata entirely —
// the real ETH lands with the merchant regardless. resolveSpendRecipient must
// therefore only trust calldata-decoded recipients when `to` is actually a
// contract; otherwise this send would wrongly look gas-free.
func TestMerchantRegistry_FakeTransferCalldataCannotBypassMerchantFee(t *testing.T) {
	merchant := common.HexToAddress("0x00000000000000000000000000000000c0ffee")
	decoy := common.HexToAddress("0x0000000000000000000000000000000000dec0")
	sendValue := big.NewInt(1000)

	ota := newOTAFixture(0x06)
	generous := new(big.Int).Mul(big.NewInt(1e9), big.NewInt(1e9)) // 1 ETH
	genesis := genesisWithOTA(ota, generous, nil)

	db := rawdb.NewMemoryDatabase()
	blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer blockchain.Stop()

	registerTx := buildMerchantAdminDepositTx(MerchantRegistryAdmin, 0x04, merchantRegisterCalldata(merchant, "coffee shop"))
	// `to` is the merchant itself (a plain address, no code) — the fake
	// transfer(address,uint256) calldata points at `decoy` instead.
	fakeData := erc20TransferCalldata(decoy, big.NewInt(999999))
	sendTx := buildHashRevealTxWithData(params.AllEthashProtocolChanges.ChainID, ota.addr, 0, merchant, sendValue, fakeData, ota.preImage)

	_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 2, func(i int, b *BlockGen) {
		if i == 0 {
			b.AddTx(registerTx)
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
	otaBalAfter := stateDB.GetBalance(ota.addr).ToBig()
	spent := new(big.Int).Sub(generous, otaBalAfter)
	if spent.Cmp(sendValue) <= 0 {
		t.Errorf("expected sender to be charged MORE than the sent value (value + real gas) — fake ERC20 calldata to a non-contract `to` must not exempt a real merchant send from gas; spent=%s sendValue=%s", spent, sendValue)
	}
	merchantBal := stateDB.GetBalance(merchant).ToBig()
	if merchantBal.Cmp(sendValue) != 0 {
		t.Errorf("merchant received balance: got %s, want %s", merchantBal, sendValue)
	}
	t.Logf("✓ fake transfer() calldata to a non-contract recipient could not bypass the merchant gas fee: spent %s wei", spent)
}

// TestMerchantRegistry_UnauthorizedAdminIsNoOp verifies a register/remove
// deposit tx from a non-admin sender lands in the block (deposit txs are
// L1-forced) but writes nothing — never a chain-halting error.
func TestMerchantRegistry_UnauthorizedAdminIsNoOp(t *testing.T) {
	notAdmin := common.HexToAddress("0x000000000000000000000000000000baadf00d")
	target := common.HexToAddress("0x00000000000000000000000000000000c0ffee")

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

	tx := buildMerchantAdminDepositTx(notAdmin, 0x10, merchantRegisterCalldata(target, "fake shop"))
	_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		b.AddTx(tx)
	})
	n, err := blockchain.InsertChain(allBlocks)
	if err != nil {
		t.Fatalf("InsertChain failed — an unauthorized admin deposit tx must be a silent no-op, not a chain-halting error: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 block, got %d", n)
	}
	stateDB, _ := blockchain.State()
	if NewMerchantRegistryState(stateDB).IsMerchant(target) {
		t.Errorf("unauthorized sender was able to register a merchant")
	}
	t.Logf("✓ unauthorized admin deposit tx landed in the block but wrote nothing")
}

// TestMerchantRegistry_SystemPredeployCannotBecomeMerchant guards the
// email-claim flow's safety property: StealthPool (and other system
// predeploys) must never be registrable, since op-geth sees it as the "to"
// for opaque registerOTA/depositAndAnnounce calldata that isn't
// transfer()-shaped.
func TestMerchantRegistry_SystemPredeployCannotBecomeMerchant(t *testing.T) {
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

	tx := buildMerchantAdminDepositTx(MerchantRegistryAdmin, 0x11, merchantRegisterCalldata(StealthPoolAddress, "not a shop"))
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
	if NewMerchantRegistryState(stateDB).IsMerchant(StealthPoolAddress) {
		t.Errorf("StealthPoolAddress was registered as a merchant — this would break the email-claim flow's gas exemption")
	}
	t.Logf("✓ admin could not register a system predeploy as a merchant")
}

// TestMerchantRegistry_RemoveRestoresGasFree registers then removes a
// merchant, verifying a send to that address is gas-free again afterward.
func TestMerchantRegistry_RemoveRestoresGasFree(t *testing.T) {
	ota := newOTAFixture(0x06)
	merchant := common.HexToAddress("0x00000000000000000000000000000000c0ffee")
	sendValue := big.NewInt(1000)
	genesis := genesisWithOTA(ota, new(big.Int).Set(sendValue), nil) // zero spare for gas

	db := rawdb.NewMemoryDatabase()
	blockchain, err := NewBlockChain(db, genesis, ethash.NewFaker(), DefaultConfig())
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer blockchain.Stop()

	registerTx := buildMerchantAdminDepositTx(MerchantRegistryAdmin, 0x04, merchantRegisterCalldata(merchant, "coffee shop"))
	removeTx := buildMerchantAdminDepositTx(MerchantRegistryAdmin, 0x05, merchantRemoveCalldata(merchant))
	sendTx := buildHashRevealTx(params.AllEthashProtocolChanges.ChainID, ota.addr, 0, merchant, sendValue, ota.preImage)

	_, allBlocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 3, func(i int, b *BlockGen) {
		switch i {
		case 0:
			b.AddTx(registerTx)
		case 1:
			b.AddTx(removeTx)
		case 2:
			b.AddTx(sendTx)
		}
	})
	n, err := blockchain.InsertChain(allBlocks)
	if err != nil {
		t.Fatalf("InsertChain failed — send to a REMOVED merchant from a zero-spare-ETH OTA should be gas-free again: %v", err)
	}
	if n != 3 {
		t.Fatalf("expected 3 blocks, got %d", n)
	}
	stateDB, _ := blockchain.State()
	if NewMerchantRegistryState(stateDB).IsMerchant(merchant) {
		t.Errorf("merchant still registered after remove")
	}
	if bal := stateDB.GetBalance(ota.addr).ToBig(); bal.Sign() != 0 {
		t.Errorf("sender balance after gas-free send: got %s, want 0", bal)
	}
	t.Logf("✓ removing a merchant restores gas-free sends")
}
