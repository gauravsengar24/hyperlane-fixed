import { Signer, ethers } from 'ethers';

import { AbcERC721__factory } from '../../types';
import { logger } from '../../utils/logger';

import { TransferFormValues } from './types';
import { deserializeNft } from './utils';

export async function transferNft(params: TransferFormValues, signer: Signer) {
  const { nftId, recipient, chainId } = params;
  const destinationChainId = parseInt(chainId);
  logger.debug(
    `Attempting to transfer ${nftId} to ${recipient} on ${destinationChainId}`,
  );

  const nft = deserializeNft(nftId);
  const originChainId = nft.chainId;

  logger.debug('Creating AbcErc721 contract for chain:', originChainId);
  const contract = AbcERC721__factory.connect(nft.contract, signer);

  if (originChainId === destinationChainId) {
    const sender = await signer.getAddress();
    await contract['safeTransferFrom(address,address,uint256)'](
      sender,
      recipient,
      nft.tokenId,
    );
  } else {
    const WARP_DOMAIN_ID_MAP: Record<number, number> = {
      1: 1,       // Ethereum Mainnet
      5: 5,       // Ethereum Goerli
      80001: 80001, // Mumbai/Polygon
      137: 137,   // Polygon Mainnet
    };
    const domainId = WARP_DOMAIN_ID_MAP[destinationChainId];
    if (!domainId) {
      throw new Error(`No Hyperlane domain mapping for chain ID ${destinationChainId}`);
    }
    const tx = await contract.transferRemote(domainId, recipient, nft.tokenId, {
      value: ethers.utils.parseEther('0.01'),
    });
    await tx.wait();
  }
}
