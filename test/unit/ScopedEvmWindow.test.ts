import { expect } from "chai";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { spawnSync } from "child_process";
import {
  parseScopedWindowArgs,
  prepareScopedEvmWindow,
  verifyScopedWindowResponse
} from "../../scripts/open-scoped-evm-window";
import {
  DEFAULT_EVM_WINDOW_BLOCKS,
  DEFAULT_EVM_WINDOW_MAX_TXS,
  DEFAULT_EVM_WINDOW_MAX_VALUE_UQOR,
  DEFAULT_EVM_WINDOW_COSMOS_FEE_UQOR
} from "../../scripts/lib/safetyGuards";

describe("Stage 3: Scoped EVM Authorization Window Guards", function () {
  const v2Address = "0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0";

  describe("CLI Argument Parsing (Dry-Run by Default)", function () {
    it("defaults to dry-run when no flags are passed", function () {
      expect(parseScopedWindowArgs([])).to.deep.equal({ broadcast: false });
    });

    it("enables broadcast only when --broadcast is explicitly passed", function () {
      expect(parseScopedWindowArgs(["--broadcast"])).to.deep.equal({ broadcast: true });
    });

    it("rejects invalid or unknown arguments", function () {
      for (const bad of [
        ["--dry-run"],
        ["--unknown"],
        ["--broadcast=false"],
        ["--target", v2Address],
        ["extra"]
      ]) {
        expect(() => parseScopedWindowArgs(bad)).to.throw(/Invalid argument/);
      }
    });
  });

  describe("Post-Broadcast Scoped Window Verification", function () {
    it("accepts a live window scoped exclusively to the exact V2 contract", function () {
      expect(() =>
        verifyScopedWindowResponse(
          {
            found: true,
            live: true,
            allowedTargets: [v2Address.toLowerCase()]
          },
          v2Address
        )
      ).to.not.throw();
    });

    it("rejects windows that are missing, not live, unscoped, multi-target, or mismatched", function () {
      expect(() =>
        verifyScopedWindowResponse({ found: false, live: false, allowedTargets: [v2Address] }, v2Address)
      ).to.throw(/window not live/);

      expect(() =>
        verifyScopedWindowResponse({ found: true, live: false, allowedTargets: [v2Address] }, v2Address)
      ).to.throw(/window not live/);

      expect(() =>
        verifyScopedWindowResponse({ found: true, live: true, allowedTargets: [] }, v2Address)
      ).to.throw(/allowedTargets mismatch/);

      expect(() =>
        verifyScopedWindowResponse(
          {
            found: true,
            live: true,
            allowedTargets: [v2Address, "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44"]
          },
          v2Address
        )
      ).to.throw(/allowedTargets mismatch/);

      expect(() =>
        verifyScopedWindowResponse(
          {
            found: true,
            live: true,
            allowedTargets: ["0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44"]
          },
          v2Address
        )
      ).to.throw(/allowedTargets mismatch/);
    });
  });

  describe("Dry-Run Execution & Parameter Validation", function () {
    let tmpDir: string;

    beforeEach(function () {
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-scoped-win-"));
      fs.writeFileSync(
        path.join(tmpDir, "diana-v2.json"),
        JSON.stringify({
          protocolVersion: "V2",
          network: "diana",
          chainId: 9800,
          contractAddress: v2Address
        })
      );
    });

    afterEach(function () {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    it("builds exact scoped parameters for Diana (chainId 9800) and rejects mismatched target", async function () {
      const plan = await prepareScopedEvmWindow({
        deploymentsDir: tmpDir,
        expectedTargetAddress: v2Address,
        senderCosmosAddress: "qor10hnadnrnqqh5ffmrxsuj24wf5nwupdtp0zw8kt"
      });

      expect(plan.chainId).to.equal(9800);
      expect(plan.v2Address).to.equal(v2Address);
      expect(DEFAULT_EVM_WINDOW_COSMOS_FEE_UQOR).to.equal(200_000n);
      const val = plan.windowMsg.value as any;
      expect(val.blocks).to.equal(DEFAULT_EVM_WINDOW_BLOCKS.toString());
      expect(val.maxTxs).to.equal(DEFAULT_EVM_WINDOW_MAX_TXS.toString());
      expect(val.maxValue).to.equal(DEFAULT_EVM_WINDOW_MAX_VALUE_UQOR.toString());
      expect(val.nativeOnly).to.equal(false);
      expect(val.allowedTargets).to.deep.equal([v2Address]);

      await expect(
        prepareScopedEvmWindow({
          deploymentsDir: tmpDir,
          expectedTargetAddress: "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44"
        })
      ).to.be.rejectedWith(/Target address mismatch/);
    });

    it("runs CLI in dry-run mode without DEPLOYER_PRIVATE_KEY and rejects invalid CLI flags", function () {
      this.timeout(120_000);
      const envWithoutKey = { ...process.env };
      delete envWithoutKey.DEPLOYER_PRIVATE_KEY;

      const dryRes = spawnSync(
        process.platform === "win32" ? "npx.cmd" : "npx",
        ["ts-node", "scripts/open-scoped-evm-window.ts"],
        {
          cwd: path.resolve(__dirname, "../.."),
          env: envWithoutKey,
          encoding: "utf8",
          shell: process.platform === "win32"
        }
      );
      expect(dryRes.status).to.equal(0);
      expect(dryRes.stdout).to.include("(DRY_RUN)");
      expect(dryRes.stdout).to.include(`Target V2 Settler: ${v2Address}`);
      expect(dryRes.stdout).to.include(`allowedTargets:    ["${v2Address}"]`);
      expect(dryRes.stdout).to.include("DRY-RUN COMPLETE. No transaction signed or broadcast.");

      const badFlagRes = spawnSync(
        process.platform === "win32" ? "npx.cmd" : "npx",
        ["ts-node", "scripts/open-scoped-evm-window.ts", "--invalid-flag"],
        {
          cwd: path.resolve(__dirname, "../.."),
          env: envWithoutKey,
          encoding: "utf8",
          shell: process.platform === "win32"
        }
      );
      expect(badFlagRes.status).to.not.equal(0);
      expect(badFlagRes.stderr).to.include("Invalid argument");
    });
  });
});
