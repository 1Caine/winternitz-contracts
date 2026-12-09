// Every default of this app, in one place. All of it is public: contract addresses, token addresses
// and node addresses that need no key. A person can change the network, the node list and the vault
// contract in Settings, and those choices are kept in their own browser.

export type NetId = "mainnet" | "sepolia";
export type Token = { symbol: string; address: string; decimals: number };
export type NetConfig = {
  id: NetId;
  label: string;
  name: string;
  chainId: string;
  /** A block explorer, used only for links a person clicks. The app never requests it. */
  explorer: string;
  /** Public Starknet nodes that need no key and answer requests from a browser, tried in this order. */
  rpcs: string[];
  /** The QuantumVault contract. */
  vault: string;
  tokens: Token[];
  testnet: boolean;
};

const STRK = "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
const ETH = "0x049d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7";

export const NETWORKS: Record<NetId, NetConfig> = {
  mainnet: {
    id: "mainnet",
    label: "Mainnet",
    name: "Starknet mainnet",
    chainId: "0x534e5f4d41494e",
    explorer: "https://voyager.online",
    rpcs: ["https://starknet-rpc.publicnode.com", "https://api.zan.top/public/starknet-mainnet"],
    vault: "0x04c45b7f3e0fa499ef3441c98a6f285093676000c338356c11ba0ab039189666",
    tokens: [
      { symbol: "STRK", address: STRK, decimals: 18 },
      { symbol: "ETH", address: ETH, decimals: 18 },
      // Circle's native USDC. The bridged USDC.e is not accepted by the vault.
      { symbol: "USDC", address: "0x033068f6539f8e6e6b131e6b2b814e6c34a5224bc66947c47dab9dfee93b35fb", decimals: 6 },
    ],
    testnet: false,
  },
  sepolia: {
    id: "sepolia",
    label: "Testnet",
    name: "Starknet Sepolia",
    chainId: "0x534e5f5345504f4c4941",
    explorer: "https://sepolia.voyager.online",
    rpcs: ["https://starknet-sepolia-rpc.publicnode.com", "https://starknet-sepolia.drpc.org", "https://api.zan.top/public/starknet-sepolia"],
    vault: "0x04405835fab86a2c6ae91461330bc882cb4e66688b1b12caba1e7fa2624ce6fd",
    tokens: [
      { symbol: "STRK", address: STRK, decimals: 18 },
      { symbol: "ETH", address: ETH, decimals: 18 },
      { symbol: "USDC", address: "0x0512feac6339ff7889822cb5aa2a86c848e9d392bb0e3e237c008674feed8343", decimals: 6 },
    ],
    testnet: true,
  },
};

export const NET_IDS: NetId[] = ["mainnet", "sepolia"];
export const DEFAULT_NET: NetId = "mainnet";

/** Where the source of this app and of the contracts lives. */
export const SOURCE_URL = "https://github.com/1Caine/winternitz-contracts";
