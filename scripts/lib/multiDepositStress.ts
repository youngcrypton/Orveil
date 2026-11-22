import { ethers } from "ethers";
import * as dotenv from "dotenv";
import {
  DEFAULT_DIANA_RPC,
  DEFAULT_SETTLER_ADDRESS,
  DEFAULT_DEPLOYER_EVM
} from "./dryRunSimulation";
import {
  executeDeposit,
  simulateDeposit,
  DepositOptions,
  DepositResult,
  DepositSimulationReport,
  formatDianaExplorerLink
} from "./vaultIngress";
import { resolveDeployerSigner } from "./liveBroadcast";

dotenv.config();

export interface MultiDepositConfig {
  amounts: bigint[]; // Amounts in wei (10^18 for QOR value)
  settlerAddress?: string;
  options?: DepositOptions;
}

export interface MultiDepositReport {
  timestamp: string;
  totalDepositedWei: bigint;
  totalDepositedQor: string;
  depositCount: number;
  initialVaultBalance: bigint;
  finalVaultBalance: bigint;
  solvencyVerified: boolean;
  deposits: DepositResult[];
}

export const DEFAULT_STRESS_DEPOSIT_AMOUNTS: bigint[] = [
  ethers.parseEther("50.0"),  // Deposit 1: 50.0 QOR
  ethers.parseEther("75.0"),  // Deposit 2: 75.0 QOR
  ethers.parseEther("25.5")   // Deposit 3: 25.5 QOR (Total: 150.5 QOR)
];

/**
 * Executes a live sequential multi-deposit stress run on QoreChain Diana Testnet.
 */
export async function executeMultiDepositStress(
  config: MultiDepositConfig = { amounts: DEFAULT_STRESS_DEPOSIT_AMOUNTS }
): Promise<MultiDepositReport> {
  const provider =
    config.options?.provider ||
    new ethers.JsonRpcProvider(DEFAULT_DIANA_RPC);

  const settlerAddress = config.settlerAddress || DEFAULT_SETTLER_ADDRESS;
  const signer = config.options?.signer || resolveDeployerSigner(provider, config.options);
  const deployerAddress = await signer.getAddress();

  // 1. Audit initial deployer solvency
  const initialDeployerBal = await provider.getBalance(deployerAddress);
  const totalNeededWei = config.amounts.reduce((acc, curr) => acc + curr, 0n);

  if (initialDeployerBal < totalNeededWei + ethers.parseEther("5.0")) {
    throw new Error(
      `Insufficient deployer balance: has ${ethers.formatEther(initialDeployerBal)} QOR, needs at least ${ethers.formatEther(totalNeededWei + ethers.parseEther("5.0"))} QOR for stress deposits and gas.`
    );
  }

  // 2. Audit initial vault balance
  const initialVaultBalance = await provider.getBalance(settlerAddress);
  const depositResults: DepositResult[] = [];
  let currentExpectedVault = initialVaultBalance;

  console.log(`\n============================================================`);
  console.log(` OREVEIL MULTI-DEPOSIT VAULT INGRESS STRESS RUN`);
  console.log(` Target Vault: ${settlerAddress}`);
  console.log(` Deployer:     ${deployerAddress}`);
  console.log(` Initial Bal:  ${ethers.formatEther(initialDeployerBal)} QOR`);
  console.log(` Total Target: ${ethers.formatEther(totalNeededWei)} QOR (${config.amounts.length} deposits)`);
  console.log(`============================================================\n`);

  for (let i = 0; i < config.amounts.length; i++) {
    const amount = config.amounts[i];
    const formatted = ethers.formatEther(amount);
    console.log(`--- [Deposit ${i + 1}/${config.amounts.length}] Dispatching ${formatted} QOR to Settler Vault ---`);

    const result = await executeDeposit(ethers.ZeroAddress, amount, {
      ...config.options,
      signer,
      provider,
      settlerAddress
    });

    if (result.status !== "SUCCESS") {
      throw new Error(`Deposit ${i + 1} failed on-chain: ${result.txHash}`);
    }

    currentExpectedVault += amount;
    const isSolvent = result.contractBalanceAfter === currentExpectedVault;

    console.log(`[MINED] Tx: ${result.txHash}`);
    console.log(`        Block: ${result.blockNumber} | Gas Used: ${result.gasUsed} | Fee: ${result.feeBurnedQor} QOR`);
    console.log(`        Vault Balance: ${ethers.formatEther(result.contractBalanceAfter)} QOR (Solvent: ${isSolvent})`);
    console.log(`        Explorer: ${result.explorerUrl}\n`);

    depositResults.push(result);
  }

  const finalVaultBalance = await provider.getBalance(settlerAddress);
  const solvencyVerified = finalVaultBalance === initialVaultBalance + totalNeededWei;

  return {
    timestamp: new Date().toISOString(),
    totalDepositedWei: totalNeededWei,
    totalDepositedQor: ethers.formatEther(totalNeededWei),
    depositCount: depositResults.length,
    initialVaultBalance,
    finalVaultBalance,
    solvencyVerified,
    deposits: depositResults
  };
}

/**
 * Formats a clean ASCII summary table of the multi-deposit stress run.
 */
export function formatMultiDepositSummary(report: MultiDepositReport): string {
  const lines: string[] = [
    `+----------------------------------------------------------------------------------------------------+`,
    `|                       OREVEIL LIVE MULTI-DEPOSIT STRESS EXECUTION SUMMARY                         |`,
    `+----------------------------------------------------------------------------------------------------+`,
    `| Total Deposited:      ${report.totalDepositedQor.padEnd(76)} |`,
    `| Number of Deposits:   ${report.depositCount.toString().padEnd(76)} |`,
    `| Initial Vault Bal:    ${(ethers.formatEther(report.initialVaultBalance) + " QOR").padEnd(76)} |`,
    `| Final Vault Bal:      ${(ethers.formatEther(report.finalVaultBalance) + " QOR").padEnd(76)} |`,
    `| Solvency Audit:       ${(report.solvencyVerified ? "VERIFIED (100% Match down to single wei)" : "FAILED").padEnd(76)} |`,
    `+---+----------------------+------------+--------------+-------------------+-------------------------+`,
    `| # | Amount (QOR)         | Block      | Gas Used     | Fee Burned (QOR)  | Tx Hash                 |`,
    `+---+----------------------+------------+--------------+-------------------+-------------------------+`
  ];

  for (let i = 0; i < report.deposits.length; i++) {
    const d = report.deposits[i];
    const idx = (i + 1).toString().padEnd(1);
    const amt = (ethers.formatEther(d.amount) + " QOR").padEnd(20);
    const blk = d.blockNumber.toString().padEnd(10);
    const gas = d.gasUsed.toString().padEnd(12);
    const fee = d.feeBurnedQor.padEnd(17);
    const tx = (d.txHash.substring(0, 10) + "...").padEnd(23);
    lines.push(`| ${idx} | ${amt} | ${blk} | ${gas} | ${fee} | ${tx} |`);
  }

  lines.push(`+---+----------------------+------------+--------------+-------------------+-------------------------+`);
  return lines.join("\n");
}
