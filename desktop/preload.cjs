const { contextBridge, ipcRenderer } = require('electron');

const tokenArg = process.argv.find((arg) => arg.startsWith('--vs-desktop-token='));
const desktopToken = tokenArg ? tokenArg.slice('--vs-desktop-token='.length) : '';

contextBridge.exposeInMainWorld('voteShieldDesktop', {
  isDesktop: true,
  desktopToken,
  openVotingPage: () => ipcRenderer.invoke('vs:open-voting-page'),
});
