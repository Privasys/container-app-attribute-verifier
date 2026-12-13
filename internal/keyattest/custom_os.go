// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package keyattest

// Custom operating systems the verifier accepts (Bertrand, 2026-12-13,
// option (b)): a phone with a locked bootloader running an OS signed with
// its own verified boot key passes only if that key is on this list. A
// rooted or unlocked phone is refused whatever it runs.
//
// The list is compiled in, so it is part of the measured image: changing it
// is a release. Each entry is the RootOfTrust verifiedBootKey (the SHA-256
// of the OS's verified boot public key), lowercase hex.
//
// GrapheneOS: https://grapheneos.org/attestation.json, timestamp 1796854324
// (2026-12-09), 25 keys, checked with ssh-keygen -Y verify against
// https://grapheneos.org/allowed_signers (namespace "attestation keys",
// ECDSA key SHA256:76bgcCAUVFSZK6VuQm/f1VyzoXGATL7R9ib+b8RIzDc). Re-sync
// when GrapheneOS adds devices; the timestamp must only go forward.
var customOSBootKeysHex = []string{
	"a9c30aad5ed07dbc8b0b0d2acba0285c511bdc86830ab78d49334fcfd15ad43a", // GrapheneOS Pixel 11 Pro Fold
	"304c28314919ed32bf0aaccbe20b1c4ab88f5a46b3585ee09825946c8e74ef24", // GrapheneOS Pixel 11 Pro XL
	"56593d128a1b547b22f325ac8c032cfc14defaaf60d27d5fcf002496a8e80d14", // GrapheneOS Pixel 11 Pro
	"3d107a0d540a4bc50c2f20835138d00b7e9738ad29b09c95d9a26f18e8a8aeb1", // GrapheneOS Pixel 11
	"d8f879d10419eddc9fcda6280718be763f6bf12299e1f72df3ea8ad8a8eb7f80", // GrapheneOS Pixel 10a
	"55a2d44103e56d5ec65496399c417987ba77730e6488fc60ba058d09fc3caee3", // GrapheneOS Pixel 10 Pro Fold
	"141d7fc32af7958a416f2661b37cf6f27bfb376fb5ce616aeaa27a82c7a04f74", // GrapheneOS Pixel 10 Pro XL
	"4e8ee8f717754052198ca6d2d3aaa232e2461b4293c0d6f297e519cc778de093", // GrapheneOS Pixel 10 Pro
	"3f7415ea26f5df5b14ea6d153256071a7a1af9ce7b0970b7311cc463c7ea02c7", // GrapheneOS Pixel 10
	"0508de44ee00bfb49ece32c418af1896391abde0f05b64f41bc9a2dfb589445b", // GrapheneOS Pixel 9a
	"af4d2c6e62be0fec54f0271b9776ff061dd8392d9f51cf6ab1551d346679e24c", // GrapheneOS Pixel 9 Pro Fold
	"55d3c2323db91bb91f20d38d015e85112d038f6b6b5738fe352c1a80dba57023", // GrapheneOS Pixel 9 Pro XL
	"f729cab861da1b83fdfab402fc9480758f2ae78ee0b61c1f2137dd1ab7076e86", // GrapheneOS Pixel 9 Pro
	"9e6a8f3e0d761a780179f93acd5721ba1ab7c8c537c7761073c0a754b0e932de", // GrapheneOS Pixel 9
	"096b8bd6d44527a24ac1564b308839f67e78202185cbff9cfdcb10e63250bc5e", // GrapheneOS Pixel 8a
	"896db2d09d84e1d6bb747002b8a114950b946e5825772a9d48ba7eb01d118c1c", // GrapheneOS Pixel 8 Pro
	"cd7479653aa88208f9f03034810ef9b7b0af8a9d41e2000e458ac403a2acb233", // GrapheneOS Pixel 8
	"ee0c9dfef6f55a878538b0dbf7e78e3bc3f1a13c8c44839b095fe26dd5fe2842", // GrapheneOS Pixel Fold
	"94df136e6c6aa08dc26580af46f36419b5f9baf46039db076f5295b91aaff230", // GrapheneOS Pixel Tablet
	"508d75dea10c5cbc3e7632260fc0b59f6055a8a49dd84e693b6d8899edbb01e4", // GrapheneOS Pixel 7a
	"bc1c0dd95664604382bb888412026422742eb333071ea0b2d19036217d49182f", // GrapheneOS Pixel 7 Pro
	"3efe5392be3ac38afb894d13de639e521675e62571a8a9b3ef9fc8c44fd17fa1", // GrapheneOS Pixel 7
	"08c860350a9600692d10c8512f7b8e80707757468e8fbfeea2a870c0a83d6031", // GrapheneOS Pixel 6a
	"439b76524d94c40652ce1bf0d8243773c634d2f99ba3160d8d02aa5e29ff925c", // GrapheneOS Pixel 6 Pro
	"f0a890375d1405e62ebfd87e8d3f475f948ef031bbf9ddd516d5f600a23677e8", // GrapheneOS Pixel 6
}

// customOSListDigest is SHA-256 over the keys in order, as computed from
// GrapheneOS's signed attestation.json; a test checks the list against it.
const customOSListDigest = "a8735e9a622fab39b02cb3c6a6300278d5016031136eeca32a932d5492b111f4"

// CustomOSBootKeys returns the accepted custom-OS verified boot keys.
func CustomOSBootKeys() [][]byte {
	out := make([][]byte, len(customOSBootKeysHex))
	for i, h := range customOSBootKeysHex {
		out[i] = mustHex(h)
	}
	return out
}
