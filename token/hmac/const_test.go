// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package hmac

const (
	validSecret   = "1234567890123456789012345678901234567890"
	otherSecret   = "abcdefgh90123456789012345678901234567890"
	rotatedSecret = "0000000090123456789012345678901234567890"
	shortSecret   = "abcdefgh90123456789012345678901"
)

const (
	fixtureKeyIDTokenDefault = "key-0001_AgkQFx4lLDM6QUhPVl1ka3J5gIeOlZyjqrG4v8bN1Ns.ZqcrCXhzjhdZIRJDcUtSyVtISJnaC4QKy1aykVw_jaE"
	fixtureKeyIDTokenHS256   = "key-0001_AgkQFx4lLDM6QUhPVl1ka3J5gIeOlZyjqrG4v8bN1Ns.nq7W3PVLZj__zbENfCNYIzJmTXPjjNBkUInH53GiA4s"
	fixtureKeyIDTokenHS384   = "key-0001_AgkQFx4lLDM6QUhPVl1ka3J5gIeOlZyjqrG4v8bN1Ns.z85lOQFemzwnjEnktNJFwy8k4BvpaXDfhizYtzhQXj3NRI7moJAP_kIruP8BZEH0"
	fixtureKeyIDTokenHS512   = "key-0001_AgkQFx4lLDM6QUhPVl1ka3J5gIeOlZyjqrG4v8bN1Ns.xoIfz8GS6cbDVUBN8PD5ec-VDiMUt_2w1UuEIF6IriB06vuJX-JhghH5csY-zbTBoaZtX8ANbJ0WdV8PsZMhCw"

	fixtureHMACForString           = "NPeDCdn_Yz9VnPyggLvKc_rddwAtSxshQLQe3gIM7JA"
	fixtureHMACForStringLongSecret = "xsg_sc3TBLuysCYgnItQLy5tJ8pY-KeIuedW24pNuIw"

	fixtureTokenValidSecret            = "AgkQFx4lLDM6QUhPVl1ka3J5gIeOlZyjqrG4v8bN1Ns.Al8iQYbVyc7WsileAfYL9xBNLCFsOfaiWxML0p5N67k"
	fixtureTokenValidSecretSeparator   = "abcdefgh_AgkQFx4lLDM6QUhPVl1ka3J5gIeOlZyjqA.x2LtnP_m8oRudnP0uI_F6-0jImXwa7MKR8rtf8SLa7A"
	fixtureTokenOtherSecret            = "AgkQFx4lLDM6QUhPVl1ka3J5gIeOlZyjqrG4v8bN1Ns.DBijn-x4HH4iRFQYRC1f6c4KOQvJAHLtP47Jvu03Db4"
	fixtureTokenOtherSecretSeparator   = "abcdefgh_AgkQFx4lLDM6QUhPVl1ka3J5gIeOlZyjqA.EBOlUpwAYm35nRu4vJbMEDBtMcnuzL4DARTiKybPPtY"
	fixtureTokenRotatedSecret          = "AgkQFx4lLDM6QUhPVl1ka3J5gIeOlZyjqrG4v8bN1Ns.vveeOPdwUtBF5YSn8Rv-wy2A4AsblIGKPYeVkGVMcyo"
	fixtureTokenRotatedSecretSeparator = "abcdefgh_AgkQFx4lLDM6QUhPVl1ka3J5gIeOlZyjqA.TkAkEm8cFQ62Nz6Esmt0W-1tMVyShmxdAhQ8SAGezaA"
)
