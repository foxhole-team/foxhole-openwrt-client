'use strict';

import * as fs from 'fs';
import * as policy from './update-model.uc';

function fail() { policy.fail('PACKAGE_VERIFICATION_FAILED'); };

function private_root(root) {
	if (!match(root, /^\/tmp\/foxhole\/(update-job-[a-f0-9]{32}\/(candidate|rollback)\/extracted|ram-updates\/candidates\/candidate-[a-f0-9]{32}\/root)$/)) fail();
	let at = '/tmp', parts = split(substr(root, 5), '/');
	for (let part in parts) {
		at += '/' + part;
		let info = fs.lstat(at);
		if (info?.type != 'directory' || info.uid != 0 || info.gid != 0 || (info.mode & 0o022)) fail();
	}
	let mounts = fs.readfile('/proc/self/mountinfo', 524289);
	if (mounts == null || length(mounts) > 524288) fail();
	for (let row in split(mounts, '\n')) {
		let target = split(row, ' ')[4];
		if (target == root || index(target || '', root + '/') == 0) fail();
	}
};

// Release only disposable copies from the signed manifest. The active generation,
// native rollback archives, user configuration and bootstrap bank stay intact.
export function discard_extraction(root, document) {
	policy.base_layout(document, document.info.version);
	private_root(root);
	let directories = {}, files = [], device = sprintf('%J', fs.lstat(root).dev);
	for (let folder in document.paths) {
		let path = root;
		directories[root] = true;
		for (let part in folder.name ? split(folder.name, '/') : []) {
			path += '/' + part;
			if (directories[path]) continue;
			let info = fs.lstat(path);
			if (info?.type != 'directory' || info.uid != 0 || info.gid != 0 ||
			    (info.mode & 0o022) || sprintf('%J', info.dev) != device) fail();
			directories[path] = true;
		}
		for (let entry in folder.files || []) {
			if (!match(entry.name, /^[a-zA-Z0-9_+.-]+$/)) fail();
			let item = path + '/' + entry.name, actual = fs.lstat(item);
			if (actual?.type != 'file' || actual.nlink != 1 || actual.uid != 0 || actual.gid != 0 ||
			    (actual.mode & 0o022) || actual.size != entry.size || sprintf('%J', actual.dev) != device) fail();
			push(files, item);
		}
	}
	for (let path in files) if (!fs.unlink(path)) fail();
	for (let path in sort(keys(directories), (a,b) => length(b) - length(a))) if (!fs.rmdir(path)) fail();
};
