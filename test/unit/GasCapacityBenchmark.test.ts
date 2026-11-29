import { expect } from "chai";
import { ethers } from "hardhat";
import * as crypto from "crypto";
import { OreVeilSettler } from "../../typechain-types";
import { encodeBatchDA, CanonicalBatchDAPayload } from "../../sequencer/batchEncoding";

const BYTECODE_RETURN_TRUE =
  "0x600160005260206000f3";

function computeAccountRootV2(accounts: Array<{ trader: string; asset: string; balance: bigint }>): string {
  const nonZero = accounts
    .filter((a) => a.balance > 0n)
    .sort((a, b) => {
      const ta = a.trader.toLowerCase();
      const tb = b.trader.toLowerCase();
      if (ta < tb) return -1;
      if (ta > tb) return 1;
      const aa = a.asset.toLowerCase();
      const ab = b.asset.toLowerCase();
      return aa < ab ? -1 : aa > ab ? 1 : 0;
    });
  if (nonZero.length === 0) return ethers.ZeroHash;
  let layer = nonZero.map((a) =>
    ethers.solidityPackedKeccak256(
      ["uint8", "string", "address", "address", "uint256"],
      [0x00, "OREVEIL_ACCT_V2", a.trader, a.asset, a.balance]
    )
  );
  while (layer.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      if (i + 1 < layer.length) {
        const [x, y] =
          BigInt(layer[i]) <= BigInt(layer[i + 1]) ? [layer[i], layer[i + 1]] : [layer[i + 1], layer[i]];
        next.push(ethers.solidityPackedKeccak256(["uint8", "bytes32", "bytes32"], [0x01, x, y]));
      } else {
        next.push(layer[i]);
      }
    }
    layer = next;
  }
  return ethers.solidityPackedKeccak256(
    ["string", "uint256", "bytes32"],
    ["OREVEIL_STATE_ROOT_V2", BigInt(nonZero.length), layer[0]]
  );
}

describe("V2 Account-State Challenge Gas & Capacity Benchmark", function () {
  this.timeout(120000);

  it("measures challengeStateTransition gas across 10..200 accounts", async function () {
    const [owner, sequencer, challenger] = await ethers.getSigners();
    await ethers.provider.send("hardhat_setCode", [
      "0x0000000000000000000000000000000000000a01",
      BYTECODE_RETURN_TRUE
    ]);

    const pubKey = ethers.hexlify(crypto.randomBytes(2592));
    const statusCtrl = await (await ethers.getContractFactory("MockPQCStatus")).deploy();
    await statusCtrl.configure(true, 1, pubKey, true, false);
    const statusRelay = await (
      await ethers.getContractFactory("MockPQCStatusRelay")
    ).deploy(await statusCtrl.getAddress());
    await ethers.provider.send("hardhat_setCode", [
      "0x0000000000000000000000000000000000000a02",
      await ethers.provider.getCode(await statusRelay.getAddress())
    ]);

    const feeVault = "0x000000000000000000000000000000000000fee1";
    const validSig = ethers.hexlify(crypto.randomBytes(4627));

    for (const N of [10, 25, 50, 100, 150, 200, 256]) {
      const settler = (await (
        await ethers.getContractFactory("OreVeilSettler")
      ).deploy(owner.address)) as unknown as OreVeilSettler;
      await settler.connect(owner).setTrustedFeeVault(feeVault);
      await settler
        .connect(sequencer)
        .registerSequencer(pubKey, ethers.keccak256(crypto.randomBytes(1568)), owner.address, {
          value: ethers.parseEther("10.0")
        });

      const traders = Array.from({ length: Math.ceil(N / 2) }, (_, i) =>
        ethers.getAddress("0x" + (i + 1).toString(16).padStart(40, "0"))
      );
      const tokenA = "0x0000000000000000000000000000000000000000";
      const tokenB = "0x000000000000000000000000000000000000aaaa";
      const accounts: Array<{ trader: string; asset: string; balance: bigint }> = [];
      for (const t of traders) {
        if (accounts.length < N) accounts.push({ trader: t, asset: tokenA, balance: ethers.parseEther("10") });
        if (accounts.length < N) accounts.push({ trader: t, asset: tokenB, balance: ethers.parseEther("100") });
      }
      accounts.sort((a, b) => {
        const ta = a.trader.toLowerCase();
        const tb = b.trader.toLowerCase();
        if (ta < tb) return -1;
        if (ta > tb) return 1;
        return a.asset.toLowerCase() < b.asset.toLowerCase() ? -1 : 1;
      });

      const root1 = computeAccountRootV2(accounts);
      const da1 = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        feeVault,
        postAccountCount: accounts.length,
        markets: [],
        withdrawals: []
      });
      await settler.connect(sequencer).settleBatch(1n, ethers.ZeroHash, root1, ethers.ZeroHash, da1, validSig);
      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);

      // Batch 2: tampered state root starting from N accounts + 2 fills
      const t0 = traders[0];
      const t1 = traders[1];
      const da2Obj: CanonicalBatchDAPayload = {
        version: 2,
        batchId: 2n,
        epochId: 2n,
        feeVault,
        postAccountCount: accounts.length,
        markets: [
          {
            baseToken: tokenA,
            quoteToken: tokenB,
            clearingPrice: ethers.parseEther("10"),
            totalVolume: ethers.parseEther("1"),
            fills: [
              {
                orderNonce: 1n,
                trader: t0,
                orderId: ethers.keccak256(Buffer.from("b")),
                side: "BUY",
                baseAmountFilled: ethers.parseEther("1"),
                quoteAmountFilled: ethers.parseEther("10"),
                feeAmount: 0n
              },
              {
                orderNonce: 2n,
                trader: t1,
                orderId: ethers.keccak256(Buffer.from("s")),
                side: "SELL",
                baseAmountFilled: ethers.parseEther("1"),
                quoteAmountFilled: ethers.parseEther("9"),
                feeAmount: ethers.parseEther("1")
              }
            ]
          }
        ],
        withdrawals: []
      };
      const da2 = encodeBatchDA(da2Obj);
      const forgedRoot2 = ethers.keccak256(Buffer.from(`forged-${N}`));
      await settler.connect(sequencer).settleBatch(2n, root1, forgedRoot2, ethers.ZeroHash, da2, validSig);

      const calldata = settler.interface.encodeFunctionData("challengeStateTransition", [
        2n,
        da2,
        accounts,
        0n,
        0n
      ]);
      const tx = await settler.connect(challenger).challengeStateTransition(2n, da2, accounts, 0n, 0n);
      const rcpt = await tx.wait();
      console.log(
        `BENCHMARK N=${N}: calldataBytes=${ethers.getBytes(calldata).length}, gasUsed=${rcpt!.gasUsed.toString()}`
      );
      expect(rcpt!.gasUsed).to.be.lessThan(30_000_000n);
    }
  });

  it("rejects batches exceeding MAX_CHALLENGEABLE_ACCOUNTS (257 > 256) with AccountCapacityExceeded and mismatched counts with AccountCountMismatch", async function () {
    const [owner, sequencer] = await ethers.getSigners();
    await ethers.provider.send("hardhat_setCode", [
      "0x0000000000000000000000000000000000000a01",
      BYTECODE_RETURN_TRUE
    ]);
    const pubKey = ethers.hexlify(crypto.randomBytes(2592));
    const statusCtrl = await (await ethers.getContractFactory("MockPQCStatus")).deploy();
    await statusCtrl.configure(true, 1, pubKey, true, false);
    const statusRelay = await (
      await ethers.getContractFactory("MockPQCStatusRelay")
    ).deploy(await statusCtrl.getAddress());
    await ethers.provider.send("hardhat_setCode", [
      "0x0000000000000000000000000000000000000a02",
      await ethers.provider.getCode(await statusRelay.getAddress())
    ]);
    const feeVault = "0x000000000000000000000000000000000000fee1";
    const validSig = ethers.hexlify(crypto.randomBytes(4627));
    const settler = (await (
      await ethers.getContractFactory("OreVeilSettler")
    ).deploy(owner.address)) as unknown as OreVeilSettler;
    await settler.connect(owner).setTrustedFeeVault(feeVault);
    await settler
      .connect(sequencer)
      .registerSequencer(pubKey, ethers.keccak256(crypto.randomBytes(1568)), owner.address, {
        value: ethers.parseEther("10.0")
      });

    expect(await settler.MAX_CHALLENGEABLE_ACCOUNTS()).to.equal(256n);

    const daOverCap = encodeBatchDA({
      version: 2,
      batchId: 1n,
      epochId: 1n,
      feeVault,
      postAccountCount: 257,
      markets: [],
      withdrawals: []
    });
    await expect(
      settler.connect(sequencer).settleBatch(1n, ethers.ZeroHash, ethers.keccak256(Buffer.from("s1")), ethers.ZeroHash, daOverCap, validSig)
    ).to.be.revertedWithCustomError(settler, "AccountCapacityExceeded");

    const daZeroCountNonZeroRoot = encodeBatchDA({
      version: 2,
      batchId: 1n,
      epochId: 1n,
      feeVault,
      postAccountCount: 0,
      markets: [],
      withdrawals: []
    });
    await expect(
      settler.connect(sequencer).settleBatch(1n, ethers.ZeroHash, ethers.keccak256(Buffer.from("s1")), ethers.ZeroHash, daZeroCountNonZeroRoot, validSig)
    ).to.be.revertedWithCustomError(settler, "AccountCountMismatch");
  });

  it("measures worst-case N=256 transition gas with 40 fills, 10 withdrawals, and new post-batch insertions", async function () {
    const [owner, sequencer, challenger] = await ethers.getSigners();
    await ethers.provider.send("hardhat_setCode", [
      "0x0000000000000000000000000000000000000a01",
      BYTECODE_RETURN_TRUE
    ]);
    const pubKey = ethers.hexlify(crypto.randomBytes(2592));
    const statusCtrl = await (await ethers.getContractFactory("MockPQCStatus")).deploy();
    await statusCtrl.configure(true, 1, pubKey, true, false);
    const statusRelay = await (
      await ethers.getContractFactory("MockPQCStatusRelay")
    ).deploy(await statusCtrl.getAddress());
    await ethers.provider.send("hardhat_setCode", [
      "0x0000000000000000000000000000000000000a02",
      await ethers.provider.getCode(await statusRelay.getAddress())
    ]);
    const feeVault = "0x000000000000000000000000000000000000fee1";
    const validSig = ethers.hexlify(crypto.randomBytes(4627));
    const settler = (await (
      await ethers.getContractFactory("OreVeilSettler")
    ).deploy(owner.address)) as unknown as OreVeilSettler;
    await settler.connect(owner).setTrustedFeeVault(feeVault);
    await settler
      .connect(sequencer)
      .registerSequencer(pubKey, ethers.keccak256(crypto.randomBytes(1568)), owner.address, {
        value: ethers.parseEther("10.0")
      });

    const tokenA = "0x0000000000000000000000000000000000000000";
    const tokenB = "0x000000000000000000000000000000000000aaaa";
    // 255 prevAccounts + 1 feeVault added in Batch 2 = 256 postAccounts
    const prevAccounts: Array<{ trader: string; asset: string; balance: bigint }> = [];
    const traders = Array.from({ length: 128 }, (_, i) =>
      ethers.getAddress("0x" + (i + 1).toString(16).padStart(40, "0"))
    );
    for (const t of traders) {
      if (prevAccounts.length < 255) prevAccounts.push({ trader: t, asset: tokenA, balance: ethers.parseEther("100") });
      if (prevAccounts.length < 255) prevAccounts.push({ trader: t, asset: tokenB, balance: ethers.parseEther("1000") });
    }
    prevAccounts.sort((a, b) => {
      const ta = a.trader.toLowerCase();
      const tb = b.trader.toLowerCase();
      if (ta < tb) return -1;
      if (ta > tb) return 1;
      return a.asset.toLowerCase() < b.asset.toLowerCase() ? -1 : 1;
    });

    const root1 = computeAccountRootV2(prevAccounts);
    const da1 = encodeBatchDA({
      version: 2,
      batchId: 1n,
      epochId: 1n,
      feeVault,
      postAccountCount: prevAccounts.length,
      markets: [],
      withdrawals: []
    });
    await settler.connect(sequencer).settleBatch(1n, ethers.ZeroHash, root1, ethers.ZeroHash, da1, validSig);
    await ethers.provider.send("evm_increaseTime", [60]);
    await ethers.provider.send("evm_mine", []);

    const fills = [];
    for (let i = 0; i < 20; i++) {
      fills.push({
        orderNonce: BigInt(i * 2 + 1),
        trader: traders[i * 2],
        orderId: ethers.keccak256(Buffer.from(`b-${i}`)),
        side: "BUY" as const,
        baseAmountFilled: ethers.parseEther("1"),
        quoteAmountFilled: ethers.parseEther("10"),
        feeAmount: 0n
      });
      fills.push({
        orderNonce: BigInt(i * 2 + 2),
        trader: traders[i * 2 + 1],
        orderId: ethers.keccak256(Buffer.from(`s-${i}`)),
        side: "SELL" as const,
        baseAmountFilled: ethers.parseEther("1"),
        quoteAmountFilled: ethers.parseEther("9"),
        feeAmount: ethers.parseEther("1")
      });
    }
    const withdrawals = [];
    for (let i = 0; i < 10; i++) {
      withdrawals.push({
        index: i,
        recipient: traders[i],
        asset: tokenA,
        amount: ethers.parseEther("1")
      });
    }
    const da2 = encodeBatchDA({
      version: 2,
      batchId: 2n,
      epochId: 2n,
      feeVault,
      postAccountCount: 256,
      markets: [
        {
          baseToken: tokenA,
          quoteToken: tokenB,
          clearingPrice: ethers.parseEther("10"),
          totalVolume: ethers.parseEther("20"),
          fills
        }
      ],
      withdrawals
    });
    const forgedRoot2 = ethers.keccak256(Buffer.from("forged-worst-case-256"));
    await settler.connect(sequencer).settleBatch(2n, root1, forgedRoot2, ethers.ZeroHash, da2, validSig);

    const calldata = settler.interface.encodeFunctionData("challengeStateTransition", [
      2n,
      da2,
      prevAccounts,
      0n,
      0n
    ]);
    const tx = await settler.connect(challenger).challengeStateTransition(2n, da2, prevAccounts, 0n, 0n);
    const rcpt = await tx.wait();
    console.log(
      `BENCHMARK WORST-CASE N=256 (40 fills, 10 withdrawals): calldataBytes=${ethers.getBytes(calldata).length}, gasUsed=${rcpt!.gasUsed.toString()}`
    );
    expect(rcpt!.gasUsed).to.be.lessThan(5_000_000n);
  });
});
