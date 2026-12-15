const fs = require("fs");
const path = require("path");
const hre = require("hardhat");

async function main() {
  const [deployer] = await hre.ethers.getSigners();
  console.log("Deploying ProductSureRegistry with account:", deployer.address);

  const Registry = await hre.ethers.getContractFactory("ProductSureRegistry");
  const registry = await Registry.deploy();
  await registry.waitForDeployment();

  const contractAddress = await registry.getAddress();
  const network = await hre.ethers.provider.getNetwork();
  const artifact = await hre.artifacts.readArtifact("ProductSureRegistry");

  const deploymentInfo = {
    contractName: "ProductSureRegistry",
    address: contractAddress,
    chainId: Number(network.chainId),
    deployer: deployer.address,
    deployedAt: new Date().toISOString(),
    abi: artifact.abi
  };

  const outPath = path.join(__dirname, "..", "deployment.json");
  fs.writeFileSync(outPath, JSON.stringify(deploymentInfo, null, 2));
  console.log("ProductSureRegistry deployed to:", contractAddress);
  console.log("Deployment info written to:", outPath);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
