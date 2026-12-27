import { expect, it } from 'vitest';
import { recordTransfer } from './sftpTransfer';
import type { SftpTransferProgress } from '../types';

it('limits completed history without losing active or resumable transfers', () => {
  const item: SftpTransferProgress = {transferId:'running',sftpId:'s1',direction:'download',
    localPath:'a', remotePath:'b', bytesTransferred:1, totalBytes:2, status:'running', error:null};
  let transfers = recordTransfer({},item);
  transfers = recordTransfer(transfers,{...item,transferId:'retry',status:'failed',checkpointId:'ck',resumable:true});
  for(let i=0;i<500;i++) {
    transfers = recordTransfer(transfers,{...item,transferId:'done-'+i,status:'completed'});
  }
  expect(Object.keys(transfers)).toHaveLength(14);
  expect(transfers.running).toBe(item);
  expect(transfers.retry.checkpointId).toBe('ck');
  expect(transfers['done-499']).toBeDefined();
});
