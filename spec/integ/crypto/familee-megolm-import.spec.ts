/*
Copyright 2024 The Matrix.org Foundation C.I.C.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

import fetchMock from "@fetch-mock/vitest";
import "fake-indexeddb/auto";
import { IDBFactory } from "fake-indexeddb";
import Olm from "@matrix-org/olm";

import { getSyncResponse, syncPromise } from "../../test-utils/test-utils";
import { ClientEvent, createClient, type MatrixClient } from "../../../src";
import * as testData from "../../test-utils/crypto-test-data";
import { E2EKeyResponder } from "../../test-utils/E2EKeyResponder";
import { SyncResponder } from "../../test-utils/SyncResponder";
import { E2EKeyReceiver } from "../../test-utils/E2EKeyReceiver";
import { encryptOlmEvent, establishOlmSession, getTestOlmAccountKeys } from "./olm-utils.ts";

afterEach(() => {
    // reset fake-indexeddb after each test, to make sure we don't leak connections
    // cf https://github.com/dumbmatter/fakeIndexedDB#wipingresetting-the-indexeddb-for-a-fresh-state
    indexedDB = new IDBFactory();
});

/**
 * Familee (private fork): the keyholder Megolm-import listener against the real Rust crypto stack.
 */
describe("familee megolm import", () => {
    const KEYHOLDER = "@agent-nm:familee.online";

    let aliceClient: MatrixClient;

    /** an object which intercepts `/keys/query` requests on the test homeserver */
    let e2eKeyResponder: E2EKeyResponder;
    let e2eKeyReceiver: E2EKeyReceiver;
    let syncResponder: SyncResponder;

    beforeEach(
        async () => {
            // anything that we don't have a specific matcher for silently returns a 404
            fetchMock.catch(404);

            const homeserverUrl = "https://server.com";
            aliceClient = createClient({
                baseUrl: homeserverUrl,
                userId: testData.TEST_USER_ID,
                accessToken: "akjgkrgjsalice",
                deviceId: testData.TEST_DEVICE_ID,
            });

            e2eKeyResponder = new E2EKeyResponder(homeserverUrl);
            e2eKeyReceiver = new E2EKeyReceiver(homeserverUrl);
            syncResponder = new SyncResponder(homeserverUrl, { e2eKeyReceiver });

            // share an encrypted room with the keyholder, so that alice tracks its device list
            syncResponder.sendOrQueueSyncResponse(getSyncResponse([KEYHOLDER]));

            // Silence warnings from the backup manager
            fetchMock.getOnce(new URL("/_matrix/client/v3/room_keys/version", homeserverUrl).toString(), {
                status: 404,
                body: { errcode: "M_NOT_FOUND" },
            });

            fetchMock.get(new URL("/_matrix/client/v3/pushrules/", homeserverUrl).toString(), {});
            fetchMock.get(new URL("/_matrix/client/versions/", homeserverUrl).toString(), {});
            fetchMock.post(
                new URL(
                    `/_matrix/client/v3/user/${encodeURIComponent(testData.TEST_USER_ID)}/filter`,
                    homeserverUrl,
                ).toString(),
                { filter_id: "fid" },
            );

            await aliceClient.initRustCrypto();
        },
        /* it can take a while to initialise the crypto library on the first pass, so bump up the timeout. */
        10000,
    );

    afterEach(async () => {
        aliceClient.stopClient();
    });

    /** Send alice a key bundle from a keyholder device, optionally without publishing that device's keys. */
    async function sendBundle(publishDevice: boolean, verifyDevice = false): Promise<void> {
        await Olm.init();
        const account = new Olm.Account();
        account.create();
        const deviceKeys = getTestOlmAccountKeys(account, KEYHOLDER, "BOTDEVICE");
        if (publishDevice) e2eKeyResponder.addDeviceKeys(deviceKeys);

        await aliceClient.startClient();
        await syncPromise(aliceClient);
        // a second sync, so that the key query triggered by the first has been processed
        syncResponder.sendOrQueueSyncResponse({});
        await syncPromise(aliceClient);

        if (verifyDevice) {
            // setDeviceVerified needs the device in alice's store; fetch it rather than relying on
            // the background key query having finished.
            await aliceClient.getCrypto()!.getUserDeviceInfo([KEYHOLDER], true);
            await aliceClient.getCrypto()!.setDeviceVerified(KEYHOLDER, "BOTDEVICE");
        }

        aliceClient.on(ClientEvent.ReceivedToDeviceMessage, ({ message }) => {
            if (message.type === "com.familee.megolm_import.v1") delivered.push(message.type);
        });
        const p2pSession = await establishOlmSession(aliceClient, e2eKeyReceiver, syncResponder, account);
        const event = encryptOlmEvent({
            sender: KEYHOLDER,
            senderKey: deviceKeys.keys[`curve25519:BOTDEVICE`],
            senderSigningKey: deviceKeys.keys[`ed25519:BOTDEVICE`],
            p2pSession,
            recipient: aliceClient.getUserId()!,
            recipientCurve25519Key: e2eKeyReceiver.getDeviceKey(),
            recipientEd25519Key: e2eKeyReceiver.getSigningKey(),
            plaintype: "com.familee.megolm_import.v1",
            plaincontent: {
                room_id: testData.MEGOLM_SESSION_DATA.room_id,
                sessions: [testData.MEGOLM_SESSION_DATA],
            },
        });
        syncResponder.sendOrQueueSyncResponse({ to_device: { events: [event] } });
        await syncPromise(aliceClient);
    }

    /** Import messages that reached the listener's event (so a negative result is a real rejection). */
    let delivered: string[] = [];
    beforeEach(() => {
        delivered = [];
    });

    const importedSessionIds = async (): Promise<string[]> =>
        (await aliceClient.getCrypto()!.exportRoomKeys()).map((key) => key.session_id);

    it("imports a session sent by a locally verified keyholder device", async () => {
        await sendBundle(true, true);

        await vi.waitFor(async () =>
            expect(await importedSessionIds()).toContain(testData.MEGOLM_SESSION_DATA.session_id),
        );
    });

    it("imports nothing from an unverified but published keyholder device", async () => {
        // Decision 8 (2026-12-02): a device the homeserver publishes is not enough.
        await sendBundle(true);
        await new Promise((resolve) => setTimeout(resolve, 500));

        expect(delivered).toEqual(["com.familee.megolm_import.v1"]);
        expect(await importedSessionIds()).not.toContain(testData.MEGOLM_SESSION_DATA.session_id);
    }, 15000);

    it("imports nothing when an unpublished device claims a pinned device id", async () => {
        // The attacker never publishes its device, but its Olm plaintext carries self-signed
        // `sender_device_keys` (MSC4147) naming BOTDEVICE. Rust reports senderDevice "BOTDEVICE",
        // and BOTDEVICE is pinned, so only the identity-key comparison rejects it.
        await Olm.init();
        const bot = new Olm.Account();
        bot.create();
        e2eKeyResponder.addDeviceKeys(getTestOlmAccountKeys(bot, KEYHOLDER, "BOTDEVICE"));
        await aliceClient.startClient();
        await syncPromise(aliceClient);
        syncResponder.sendOrQueueSyncResponse({});
        await syncPromise(aliceClient);
        await aliceClient.getCrypto()!.getUserDeviceInfo([KEYHOLDER], true);
        await aliceClient.getCrypto()!.setDeviceVerified(KEYHOLDER, "BOTDEVICE");

        const attacker = new Olm.Account();
        attacker.create();
        const fakeKeys = getTestOlmAccountKeys(attacker, KEYHOLDER, "BOTDEVICE");
        const seen: Array<{ senderDevice?: string; senderVerified?: boolean } | null> = [];
        aliceClient.on(ClientEvent.ReceivedToDeviceMessage, ({ message, encryptionInfo }) => {
            if (message.type === "com.familee.megolm_import.v1") seen.push(encryptionInfo);
        });
        const p2pSession = await establishOlmSession(aliceClient, e2eKeyReceiver, syncResponder, attacker);
        const plaintext = {
            content: { room_id: testData.MEGOLM_SESSION_DATA.room_id, sessions: [testData.MEGOLM_SESSION_DATA] },
            recipient: aliceClient.getUserId()!,
            recipient_keys: { ed25519: e2eKeyReceiver.getSigningKey() },
            keys: { ed25519: fakeKeys.keys["ed25519:BOTDEVICE"] },
            sender: KEYHOLDER,
            type: "com.familee.megolm_import.v1",
            sender_device_keys: fakeKeys,
        };
        const event = {
            content: {
                algorithm: "m.olm.v1.curve25519-aes-sha2",
                ciphertext: { [e2eKeyReceiver.getDeviceKey()]: p2pSession.encrypt(JSON.stringify(plaintext)) },
                sender_key: fakeKeys.keys["curve25519:BOTDEVICE"],
            },
            sender: KEYHOLDER,
            type: "m.room.encrypted",
        };
        syncResponder.sendOrQueueSyncResponse({ to_device: { events: [event] } });
        await syncPromise(aliceClient);
        await new Promise((resolve) => setTimeout(resolve, 500));

        expect(seen).toEqual([expect.objectContaining({ senderDevice: "BOTDEVICE", senderVerified: false })]);
        expect(await importedSessionIds()).not.toContain(testData.MEGOLM_SESSION_DATA.session_id);
    }, 15000);

    it("imports nothing when the sending device's keys are not published", async () => {
        await sendBundle(false);
        await new Promise((resolve) => setTimeout(resolve, 500));

        expect(await importedSessionIds()).not.toContain(testData.MEGOLM_SESSION_DATA.session_id);
    }, 15000);
});
