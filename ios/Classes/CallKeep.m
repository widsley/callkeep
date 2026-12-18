//
//  CallKeep.m
//  CallKeep
//
//  Copyright 2016-2019 The CallKeep Authors (see the AUTHORS file)
//  SPDX-License-Identifier: ISC, MIT
//
#import <objc/runtime.h>
#import <AVFoundation/AVFoundation.h>
#import <CommonCrypto/CommonDigest.h>

#import "CallKeep.h"

// COM-283: payload の値を安全に文字列へ正規化する。nil / NSNull / 非文字列でも
// 落とさない。不正 payload 1 通で reportNewIncomingCall が呼ばれないと、
// iOS 13+ ではアプリが強制終了され、以後 VoIP push の配送自体が停止されるため。
static NSString * _Nullable CKAsNonEmptyString(id value) {
    if ([value isKindOfClass:[NSString class]]) {
        return ((NSString *)value).length > 0 ? value : nil;
    }
    if ([value isKindOfClass:[NSNumber class]]) {
        return [value stringValue];
    }
    return nil;
}

// COM-283: sequenceId から決定的に UUID v5（RFC 4122, URL 名前空間）を生成する。
// サーバーの VoIP payload に uuid は含まれないため、CallKit へ渡す UUID を
// sequenceId から導出する。Dart 側 IncomingPushPayload の
// Uuid().v5(Namespace.url, sequenceId) と同一値になるため、再配送の重複を
// CallKit 自身が排除でき、終話系の照合も層をまたいで一致する。
static NSString *CKUuidV5FromSequenceId(NSString *sequenceId) {
    // RFC 4122 URL 名前空間 6ba7b811-9dad-11d1-80b4-00c04fd430c8
    const uint8_t ns[16] = {0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1,
                            0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8};
    NSMutableData *input = [NSMutableData dataWithBytes:ns length:16];
    [input appendData:[sequenceId dataUsingEncoding:NSUTF8StringEncoding]];
    uint8_t digest[CC_SHA1_DIGEST_LENGTH];
    CC_SHA1(input.bytes, (CC_LONG)input.length, digest);
    uint8_t uuid[16];
    memcpy(uuid, digest, 16);
    uuid[6] = (uuid[6] & 0x0F) | 0x50; // version 5
    uuid[8] = (uuid[8] & 0x3F) | 0x80; // RFC 4122 variant
    return [NSString stringWithFormat:
            @"%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
            uuid[0], uuid[1], uuid[2], uuid[3], uuid[4], uuid[5], uuid[6], uuid[7],
            uuid[8], uuid[9], uuid[10], uuid[11], uuid[12], uuid[13], uuid[14], uuid[15]];
}

// COM-556: Objective-C port of lib/utility/caller_number_parser.dart (the
// Kotlin twin is CallerNumberParser.kt). The push has no caller-number field;
// the number only exists inside the free-text displayName the PBX builds:
//   "[widsley-dev] 外線 (0649802288着信) 07012345678"  → 07012345678
//   "InboundDial 0312341234"                             → 0312341234
//   "[purwokerto] 内線 uzumaki69.un"                     → nil (no number)
// Rules (keep identical across the three ports, pinned by the shared vectors
// in com556_caller_number_parser_test.dart):
//  1. drop every "(…着信)" group — that is the called line, not the caller
//  2. take the LAST run of digits (optional leading '+')
//  3. accept only numbers that are clearly Japanese: "+81"/"81…" → "0…",
//     otherwise the run must already start with "0"; 10 or 11 digits after
//     normalization. Anything else returns nil so the call falls back to the
//     generic handle with the display text (the internal-call path). Unlike
//     normalizeTelForCustomerSearch, no leading "0" is guessed: a guessed
//     number would be dialled back from Recents, a missed match only hides
//     the customer name.
// The result becomes the CXHandle (type phoneNumber), i.e. the number iOS
// shows in Recents and dials back when the entry is tapped. Before COM-556
// the handle was the sequenceId (an internal UUID, type generic), which
// Recents showed as a "Social profile" that could not be called back.
static NSString * _Nullable CKCallerNumberFromDisplayName(NSString * _Nullable displayName) {
    if (displayName == nil || displayName.length == 0) {
        return nil;
    }
    NSRegularExpression *calledLine =
        [NSRegularExpression regularExpressionWithPattern:@"\\([^()]*着信\\)" options:0 error:nil];
    NSString *withoutCalledLine =
        [calledLine stringByReplacingMatchesInString:displayName
                                             options:0
                                               range:NSMakeRange(0, displayName.length)
                                        withTemplate:@" "];
    NSRegularExpression *digitRun =
        [NSRegularExpression regularExpressionWithPattern:@"\\+?[0-9]+" options:0 error:nil];
    NSArray<NSTextCheckingResult *> *runs =
        [digitRun matchesInString:withoutCalledLine
                          options:0
                            range:NSMakeRange(0, withoutCalledLine.length)];
    if (runs.count == 0) {
        return nil;
    }
    NSString *last = [withoutCalledLine substringWithRange:runs.lastObject.range];
    NSMutableString *digits = [NSMutableString string];
    for (NSUInteger i = 0; i < last.length; i++) {
        unichar c = [last characterAtIndex:i];
        if (c >= '0' && c <= '9') {
            [digits appendFormat:@"%C", c];
        }
    }
    if (digits.length == 0) {
        return nil;
    }
    NSString *normalized = digits;
    if ([normalized hasPrefix:@"81"] && normalized.length >= 11) {
        normalized = [@"0" stringByAppendingString:[normalized substringFromIndex:2]];
    } else if (![normalized hasPrefix:@"0"]) {
        return nil;
    }
    return (normalized.length < 10 || normalized.length > 11) ? nil : normalized;
}

// P3-7 (CMR-1136): a token as logged — its first 8 characters and its length
// only, the same shape as maskTokenForLog on the Dart side. Values of 8
// characters or fewer show no characters at all.
static NSString *CKMaskTokenForLog(NSString * _Nullable token) {
    if (token.length == 0) {
        return @"(none)";
    }
    NSString *head = token.length > 8 ? [token substringToIndex:8] : @"";
    return [NSString stringWithFormat:@"%@… (%lu chars)", head, (unsigned long)token.length];
}

// P3-7 4a (CMR-1136): whether a push is a cancel. "action" is read from data
// first, then from the top level (a blank value counts as absent), and
// compared without surrounding whitespace and case — the same rule as
// IncomingPushPayload on the Dart side. Anything else is a dial.
static BOOL CKIsCancelPush(NSDictionary *data, NSDictionary *payload) {
    NSCharacterSet *spaces = [NSCharacterSet whitespaceAndNewlineCharacterSet];
    for (NSDictionary *source in @[data ?: @{}, payload ?: @{}]) {
        NSString *action = [CKAsNonEmptyString(source[@"action"]) stringByTrimmingCharactersInSet:spaces];
        if (action.length > 0) {
            return [action.lowercaseString isEqualToString:@"cancel"];
        }
    }
    return NO;
}

// P3-7 4a (CMR-1136): the CallKit call with this UUID that has not ended yet.
static CXCall * _Nullable CKUnendedCall(CXCallObserver *observer, NSUUID *uuid) {
    for (CXCall *call in observer.calls) {
        if (!call.hasEnded && [call.UUID isEqual:uuid]) {
            return call;
        }
    }
    return nil;
}

@implementation CallKeep
{
    NSOperatingSystemVersion _version;
    bool _hasListeners;
    NSMutableArray *_delayedEvents;
}

- (FlutterMethodChannel *)eventChannel
{
    return objc_getAssociatedObject(self, _cmd);
}

- (void)setEventChannel:(FlutterMethodChannel *)eventChannel
{
    objc_setAssociatedObject(self, @selector(eventChannel), eventChannel, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static CXProvider* sharedProvider;
static NSDictionary *settings;
static NSObject<CallKeepPushDelegate>* _delegate;
// Calls ended out of Recents whose Recents entry iOS may still be writing.
static NSInteger _callsEndingOutOfRecents = 0;
// iOS writes a call to Recents shortly after it ends, reading includesCallsInRecents then.
static const NSTimeInterval kRecentsWriteDelay = 2.0;

- (instancetype)init
{
#ifdef DEBUG
    NSLog(@"[CallKeep][init]");
#endif
    if (self = [super init]) {
        _delayedEvents = [NSMutableArray array];
    }
    return self;
}

+ (id)allocWithZone:(NSZone *)zone {
    static CallKeep *sharedInstance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        sharedInstance = [super allocWithZone:zone];
    });
    return sharedInstance;
}

- (void)dealloc
{
#ifdef DEBUG
    NSLog(@"[CallKeep][dealloc]");
#endif
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    
    if (self.callKeepProvider != nil) {
        [self.callKeepProvider invalidate];
    }
    sharedProvider = nil;
}

- (BOOL)handleMethodCall:(FlutterMethodCall*)call result:(FlutterResult)result {
    NSString *method = call.method;
    NSDictionary* argsMap = call.arguments;
    if ([@"setup" isEqualToString:method]) {
        [self setup:argsMap[@"options"]];
        result(nil);
    } else if ([@"displayIncomingCall" isEqualToString:method]) {
        [self displayIncomingCall:argsMap[@"uuid"] handle:argsMap[@"handle"] handleType:argsMap[@"handleType"] hasVideo:[argsMap[@"hasVideo"] boolValue] callerName:argsMap[@"callerName"] payload:argsMap[@"additionalData"]];
        result(nil);
    } else if ([@ "startCall" isEqualToString:method]) {
        [self startCall:argsMap[@"uuid"] handle:argsMap[@"handle"] callerName:argsMap[@"callerName"] handleType:argsMap[@"handleType"] video:[argsMap[@"hasVideo"] boolValue]];
        result(nil);
    } else if ([@"isCallActive" isEqualToString:method]) {
        result(@([self isCallActive:argsMap[@"uuid"]]));
    } else if ([@"activeCalls" isEqualToString:method]) {
        result([self activeCalls]);
    } else if ([@"answerIncomingCall" isEqualToString:method]) {
        [self answerIncomingCall:argsMap[@"uuid"]];
        result(nil);
    } else if ([@"endCall" isEqualToString:method]) {
        [self endCall:argsMap[@"uuid"]];
        result(nil);
    } else if ([@"endAllCalls" isEqualToString:method]) {
        [self endAllCalls];
        result(nil);
    } else if ([@ "setOnHold" isEqualToString:method]) {
        [self setOnHold:argsMap[@"uuid"] shouldHold:[argsMap[@"hold"] boolValue]];
        result(nil);
    } else if ([@ "reportEndCallWithUUID" isEqualToString:method]) {
        if ([argsMap[@"keepOutOfRecents"] boolValue]) {
            [self reportEndCallOutOfRecents:argsMap[@"uuid"] reason:[argsMap[@"reason"] intValue]];
        } else {
            [self reportEndCallWithUUID:argsMap[@"uuid"] reason:[argsMap[@"reason"] intValue]];
        }
        result(nil);
    } else if ([@"setMutedCall" isEqualToString:method]) {
        [self setMutedCall:argsMap[@"uuid"] muted:[argsMap[@"muted"] boolValue]];
        result(nil);
    } else if ([@ "sendDTMF" isEqualToString:method]) {
        [self sendDTMF:argsMap[@"uuid"] dtmf:argsMap[@"key"]];
        result(nil);
    } else if ([@ "updateDisplay" isEqualToString:method]) {
        [self updateDisplay:argsMap[@"uuid"] callerName:argsMap[@"callerName"] uri:argsMap[@"handle"]];
        result(nil);
    } else if([@ "checkIfBusy" isEqualToString:method]){
        [self checkIfBusyWithResult:result];
    } else if([@ "checkSpeaker" isEqualToString:method]){
        [self checkSpeakerResult:result];
    } else if ([@"reportConnectingOutgoingCallWithUUID" isEqualToString:method]) {
        [self reportConnectingOutgoingCallWithUUID:argsMap[@"uuid"]];
    } else if ([@"reportConnectedOutgoingCallWithUUID" isEqualToString:method]) {
        [self reportConnectedOutgoingCallWithUUID:argsMap[@"uuid"]];
    } else if([@"reportUpdatedCall" isEqualToString:method]){
        [self reportUpdatedCall:argsMap[@"uuid"] contactIdentifier:argsMap[@"callerName"]];
        result(nil);
    } else {
        return NO;
    }
    return YES;
}

- (void)startObserving
{
    _hasListeners = YES;
    if ([_delayedEvents count] > 0) {
        [self sendEventWithName:CallKeepDidLoadWithEvents body:_delayedEvents];
    }
}

- (void)stopObserving
{
    _hasListeners = FALSE;
}

- (void)sendEventWithName:(NSString *)name body:(id)body {
    [self.eventChannel invokeMethod:name arguments:body];
}

- (void)sendEventWithNameWrapper:(NSString *)name body:(NSDictionary*)body {
    [self sendEventWithName:name body:body];
    if (_delegate && [_delegate respondsToSelector:@selector(onCallEvent:withCallData:)]) {
        [_delegate onCallEvent:name withCallData:body];
    }
}

+ (void)initCallKitProvider {
    if (settings == nil) {
        settings = [[NSUserDefaults standardUserDefaults] dictionaryForKey:@"CallKeepSettings"];
    }
    if (sharedProvider == nil) {
        sharedProvider = [[CXProvider alloc] initWithConfiguration:[CallKeep getProviderConfiguration:settings]];
    }
}

-(void)setup:(NSDictionary *)options
{
#ifdef DEBUG
    NSLog(@"[CallKeep][setup] options = %@", options);
#endif
    _version = [[[NSProcessInfo alloc] init] operatingSystemVersion];
    self.callKeepCallController = [[CXCallController alloc] init];
    NSMutableDictionary* _settings = [[NSMutableDictionary alloc] initWithDictionary:options];
    NSEnumerator *enumerator = [options keyEnumerator];
    id key;
    while ((key = [enumerator nextObject])) {
        id tmp = [options objectForKey:key];
        if ([tmp isKindOfClass:[NSString class]] || [tmp isKindOfClass:[NSNumber class]]) {
            _settings[key] = tmp;
        } else {
            _settings[key] = [tmp description];
        }
    }
    settings = _settings;
    // Store settings in NSUserDefault
    [[NSUserDefaults standardUserDefaults] setObject:settings forKey:@"CallKeepSettings"];
    [[NSUserDefaults standardUserDefaults] synchronize];
    
    [CallKeep initCallKitProvider];
    
    self.callKeepProvider = sharedProvider;
    [self.callKeepProvider setDelegate:self queue:nil];
    [self voipRegistration];
}

#pragma mark - PushKit

+ (void)setDelegate:(NSObject<CallKeepPushDelegate>* _Nullable)delegate {
    _delegate = delegate;
}

-(void)voipRegistration
{
    PKPushRegistry* voipRegistry = [[PKPushRegistry alloc] initWithQueue:dispatch_get_main_queue()];
    voipRegistry.delegate = self;
    voipRegistry.desiredPushTypes = [NSSet setWithObject:PKPushTypeVoIP];
}

- (void)pushRegistry:(PKPushRegistry *)registry didUpdatePushCredentials:(PKPushCredentials *)pushCredentials forType:(PKPushType)type {
    const unsigned *tokenBytes = [pushCredentials.token bytes];
    NSString *hexToken = [NSString stringWithFormat:@"%08x%08x%08x%08x%08x%08x%08x%08x",
                          ntohl(tokenBytes[0]), ntohl(tokenBytes[1]), ntohl(tokenBytes[2]),
                          ntohl(tokenBytes[3]), ntohl(tokenBytes[4]), ntohl(tokenBytes[5]),
                          ntohl(tokenBytes[6]), ntohl(tokenBytes[7])];
    
    NSLog(@"[VoIP Token]: %@", CKMaskTokenForLog(hexToken));
    
    [self sendEventWithNameWrapper:CallKeepPushKitToken body:@{ @"token": hexToken }];
}

- (NSString *)createUUID {
    CFUUIDRef uuidObject = CFUUIDCreate(kCFAllocatorDefault);
    NSString *uuidStr = (NSString *)CFBridgingRelease(CFUUIDCreateString(kCFAllocatorDefault, uuidObject));
    CFRelease(uuidObject);
    return [uuidStr lowercaseString];
}

// P3-7 4a (CMR-1136): a cancel push (design §1.6). A call already answered on
// this device is left alone; a call still ringing is ended as a remote hang-up
// without a new report. With no such call, the push is still reported (every
// VoIP push must reach CallKit) and the call is ended right away; Dart gets the
// usual display event and closes its side.
- (void)endCancelledCall:(NSString *)uuidString
                  handle:(NSString *)handle
              handleType:(NSString *)handleType
                hasVideo:(BOOL)hasVideo
              callerName:(NSString *)callerName
                 payload:(NSDictionary *)payload
              completion:(void (^)(void))completion
{
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:uuidString];
    CXCallObserver *observer = self.callKeepCallController.callObserver ?: [[CXCallObserver alloc] init];
    CXCall *call = uuid != nil ? CKUnendedCall(observer, uuid) : nil;
    if (call.hasConnected) {
        NSLog(@"[CallKeep] cancel push: ignored (connected)");
        completion();
        return;
    }
    if (call != nil) {
        NSLog(@"[CallKeep] cancel push: ended ringing call");
        [sharedProvider reportCallWithUUID:uuid endedAtDate:[NSDate date] reason:CXCallEndedReasonRemoteEnded];
        completion();
        return;
    }
    NSString *reportedUuid = uuid != nil ? uuidString : [self createUUID];
    NSLog(@"[CallKeep] cancel push: reported and ended");
    [CallKeep reportNewIncomingCall:reportedUuid
                             handle:handle
                         handleType:handleType
                           hasVideo:hasVideo
                         callerName:callerName
                        fromPushKit:YES
                            payload:payload
              withCompletionHandler:^{
        [sharedProvider reportCallWithUUID:[[NSUUID alloc] initWithUUIDString:reportedUuid]
                               endedAtDate:[NSDate date]
                                    reason:CXCallEndedReasonRemoteEnded];
        completion();
    }];
}


- (void)pushRegistry:(PKPushRegistry *)registry didReceiveIncomingPushWithPayload:(PKPushPayload *)payload forType:(PKPushType)type withCompletionHandler:(nonnull void (^)(void))completion {
    // Process the received push
    NSLog(@"didReceiveIncomingPushWithPayload payload = %@", payload.type);
    /* payload example.
     {
     "uuid": "xxxxx-xxxxx-xxxxx-xxxxx",
     "caller_id": "+8618612345678",
     "caller_name": "hello",
     "caller_id_type": "number",
     "has_video": false,
     }
     */
    
    NSDictionary *dic = payload.dictionaryPayload;

    if (_delegate) {
        dic = [_delegate mapPushPayload:dic];
    }
    // COM-283: delegate が nil を返しても着信報告は必須（iOS 13+ の規約）。
    if (![dic isKindOfClass:[NSDictionary class]]) {
        dic = @{};
    }

    // COM-283: 現行サーバー形式は {"data": {...}} のみ（uuid や aps alert は
    // 含まれない）。data が辞書でない場合は旧形式（トップレベルにフラット）へ
    // フォールバックして読む。
    NSDictionary *data = [dic[@"data"] isKindOfClass:[NSDictionary class]]
        ? dic[@"data"]
        : dic;

    NSString *sequenceId = CKAsNonEmptyString(data[@"sequenceId"]);
    NSString *displayName = CKAsNonEmptyString(data[@"displayName"]);
    id hasVideoRaw = data[@"hasVideo"];
    BOOL hasVideo =
        ([hasVideoRaw isKindOfClass:[NSNumber class]] && [hasVideoRaw boolValue]) ||
        ([hasVideoRaw isKindOfClass:[NSString class]] &&
         [[hasVideoRaw lowercaseString] isEqualToString:@"true"]);
    // COM-556: the handle is what Recents stores as the counterpart and dials
    // back on tap. Use the caller's number (type "number") when displayName
    // carries one; for internal calls, which have no number, fall back to the
    // display text with type "generic" — never the sequenceId.
    NSString *callerNumber = CKCallerNumberFromDisplayName(displayName);
    NSString *callHandle = callerNumber ?: (displayName ?: @"anonymous");
    NSString *callerIdType = callerNumber != nil ? @"number" : @"generic";

    // COM-283: uuid は payload に無いのが通常。sequenceId があればそれから
    // 決定的に導出し（Dart 側と同一の UUID v5）、無ければローカルで採番する。
    NSString *uuid = CKAsNonEmptyString(dic[@"uuid"]);
    if (uuid == nil) {
        uuid = sequenceId != nil ? CKUuidV5FromSequenceId(sequenceId) : [self createUUID];
    }
    BOOL isCancel = CKIsCancelPush(data, dic);

    NSLog(@"[CallKeep] PushKit push: %@ %@", isCancel ? @"cancel" : @"dial", uuid);

    if (isCancel) {
        [self endCancelledCall:uuid
                        handle:callHandle
                    handleType:callerIdType
                      hasVideo:hasVideo
                    callerName:displayName ?: @"Anonymous"
                       payload:dic
                    completion:completion];
        return;
    }

    [CallKeep reportNewIncomingCall:uuid
                             handle:callHandle
                         handleType:callerIdType
                           hasVideo:hasVideo
                         callerName:displayName ?: @"Anonymous"
                        fromPushKit:YES
                            payload:dic
              withCompletionHandler:completion];
}

- (void)pushRegistry:(PKPushRegistry *)registry didReceiveIncomingPushWithPayload:(PKPushPayload *)payload forType:(NSString *)type {
    [self pushRegistry:registry didReceiveIncomingPushWithPayload:payload forType:type withCompletionHandler:^(){
        NSLog(@"[CallKeep] received");
    }];
}


-(void) checkIfBusyWithResult:(FlutterResult)result
{
#ifdef DEBUG
    NSLog(@"[CallKeep][checkIfBusy]");
#endif
    result(@(self.callKeepCallController.callObserver.calls.count > 0));
}

-(void) checkSpeakerResult:(FlutterResult)result
{
#ifdef DEBUG
    NSLog(@"[CallKeep][checkSpeaker]");
#endif
    NSString *output = [AVAudioSession sharedInstance].currentRoute.outputs.count > 0 ? [AVAudioSession sharedInstance].currentRoute.outputs[0].portType : nil;
    result(@([output isEqualToString:@"Speaker"]));
}

#pragma mark - CXCallController call actions

// Display the incoming call to the user
-(void) displayIncomingCall:(NSString *)uuidString
                     handle:(NSString *)handle
                 handleType:(NSString *)handleType
                   hasVideo:(BOOL)hasVideo
                 callerName:(NSString * _Nullable)callerName
                    payload:(NSDictionary * _Nullable)payload
{
    [CallKeep reportNewIncomingCall: uuidString handle:handle handleType:handleType hasVideo:hasVideo callerName:callerName fromPushKit: NO payload:payload withCompletionHandler:nil];
}

-(void) startCall:(NSString *)uuidString
           handle:(NSString *)handle
       callerName:(NSString * _Nullable)callerName
       handleType:(NSString *)handleType
            video:(BOOL)video
{
#ifdef DEBUG
    NSLog(@"[CallKeep][startCall] uuidString = %@", uuidString);
#endif
    int _handleType = [CallKeep getHandleType:handleType];
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:uuidString];
    CXHandle *callHandle = [[CXHandle alloc] initWithType:_handleType value:handle];
    CXStartCallAction *startCallAction = [[CXStartCallAction alloc] initWithCallUUID:uuid handle:callHandle];
    [startCallAction setVideo:video];
    [startCallAction setContactIdentifier:callerName];
    
    CXTransaction *transaction = [[CXTransaction alloc] initWithAction:startCallAction];
    [self requestTransaction:transaction withSuccessListener:^(CXAction* action) {
        // CXStartCallAction
        if ([action isKindOfClass:[CXStartCallAction class]]) {
            CXStartCallAction *startCallAction = (CXStartCallAction *)action;
            CXCallUpdate* callUpdate = [CallKeep createCallUpdate];
            callUpdate.remoteHandle = startCallAction.handle;
            callUpdate.hasVideo = startCallAction.video;
            callUpdate.localizedCallerName = startCallAction.contactIdentifier;
            [sharedProvider reportCallWithUUID:startCallAction.callUUID updated:callUpdate];
        }
    }];
}

-(void) answerIncomingCall:(NSString *)uuidString
{
#ifdef DEBUG
    NSLog(@"[CallKeep][answerIncomingCall] uuidString = %@", uuidString);
#endif
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:uuidString];
    CXAnswerCallAction *answerCallAction = [[CXAnswerCallAction alloc] initWithCallUUID:uuid];
    CXTransaction *transaction = [[CXTransaction alloc] initWithAction:answerCallAction];
    
    [self requestTransaction:transaction];
}

-(void) endCall:(NSString *)uuidString
{
#ifdef DEBUG
    NSLog(@"[CallKeep][endCall] uuidString = %@", uuidString);
#endif
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:uuidString];
    CXEndCallAction *endCallAction = [[CXEndCallAction alloc] initWithCallUUID:uuid];
    CXTransaction *transaction = [[CXTransaction alloc] initWithAction:endCallAction];
    
    [self requestTransaction:transaction];
}

-(void) endAllCalls
{
#ifdef DEBUG
    NSLog(@"[CallKeep][endAllCalls] calls = %@", self.callKeepCallController.callObserver.calls);
#endif
    for (CXCall *call in self.callKeepCallController.callObserver.calls) {
        CXEndCallAction *endCallAction = [[CXEndCallAction alloc] initWithCallUUID:call.UUID];
        CXTransaction *transaction = [[CXTransaction alloc] initWithAction:endCallAction];
        [self requestTransaction:transaction];
    }
}

-(NSArray*)activeCalls
{
#ifdef DEBUG
    NSLog(@"[CallKeep][activeCalls]");
#endif
    CXCallObserver *callObserver = [[CXCallObserver alloc] init];
    
    NSMutableString *uuids = [NSMutableString string];
    
    for(CXCall *call in callObserver.calls){
        NSLog(@"[CallKeep] activeCall %@ ", call.UUID);
        NSString *uuid = [call.UUID UUIDString];
        [uuids appendString: uuid];
    }
    
    return [NSArray arrayWithObject:uuids];
}

-(void) setOnHold:(NSString *)uuidString shouldHold:(BOOL)shouldHold
{
#ifdef DEBUG
    NSLog(@"[CallKeep][setOnHold] uuidString = %@, shouldHold = %d", uuidString, shouldHold);
#endif
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:uuidString];
    CXSetHeldCallAction *setHeldCallAction = [[CXSetHeldCallAction alloc] initWithCallUUID:uuid onHold:shouldHold];
    CXTransaction *transaction = [[CXTransaction alloc] init];
    [transaction addAction:setHeldCallAction];
    
    [self requestTransaction:transaction];
}

-(void) reportConnectingOutgoingCallWithUUID:(NSString *)uuidString
{
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:uuidString];
    [self.callKeepProvider reportOutgoingCallWithUUID:uuid startedConnectingAtDate:[NSDate date]];
}

-(void) reportConnectedOutgoingCallWithUUID:(NSString *)uuidString
{
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:uuidString];
    [self.callKeepProvider reportOutgoingCallWithUUID:uuid connectedAtDate:[NSDate date]];
}

-(void) reportEndCallWithUUID:(NSString *)uuidString reason:(int)reason
{
    [CallKeep endCallWithUUID: uuidString reason:reason];
}

// Ends a call and keeps it out of the system's Recents. The setting is restored once iOS
// has written the call, with the app kept running until then.
-(void) reportEndCallOutOfRecents:(NSString *)uuidString reason:(int)reason
{
    _callsEndingOutOfRecents++;
    [self setIncludesCallsInRecents:NO];
    [CallKeep endCallWithUUID:uuidString reason:reason];

    __block BOOL restored = NO;
    __block UIBackgroundTaskIdentifier task = UIBackgroundTaskInvalid;
    void (^restore)(void) = ^{
        if (restored) {
            return;
        }
        restored = YES;
        _callsEndingOutOfRecents--;
        if (_callsEndingOutOfRecents == 0) {
            [self setIncludesCallsInRecents:YES];
        }
        if (task != UIBackgroundTaskInvalid) {
            [[UIApplication sharedApplication] endBackgroundTask:task];
            task = UIBackgroundTaskInvalid;
        }
    };
    task = [[UIApplication sharedApplication] beginBackgroundTaskWithName:@"CallKeepRecents"
                                                        expirationHandler:restore];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kRecentsWriteDelay * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), restore);
}

-(void) updateDisplay:(NSString *)uuidString callerName:(NSString *)callerName uri:(NSString *)uri
{
#ifdef DEBUG
    NSLog(@"[CallKeep][updateDisplay] uuidString = %@ displayName = %@ uri = %@", uuidString, callerName, uri);
#endif
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:uuidString];
    CXHandle *callHandle = [[CXHandle alloc] initWithType:CXHandleTypePhoneNumber value:uri];
    CXCallUpdate *callUpdate = [[CXCallUpdate alloc] init];
    callUpdate.localizedCallerName = callerName;
    callUpdate.remoteHandle = callHandle;
    [self.callKeepProvider reportCallWithUUID:uuid updated:callUpdate];
}

-(void) setMutedCall:(NSString *)uuidString muted:(BOOL)muted
{
#ifdef DEBUG
    NSLog(@"[CallKeep][setMutedCall] muted = %i", muted);
#endif
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:uuidString];
    CXSetMutedCallAction *setMutedAction = [[CXSetMutedCallAction alloc] initWithCallUUID:uuid muted:muted];
    CXTransaction *transaction = [[CXTransaction alloc] init];
    [transaction addAction:setMutedAction];
    [self requestTransaction:transaction];
}

-(void) sendDTMF:(NSString *)uuidString dtmf:(NSString *)key
{
#ifdef DEBUG
    NSLog(@"[CallKeep][sendDTMF] key = %@", key);
#endif
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:uuidString];
    CXPlayDTMFCallAction *dtmfAction = [[CXPlayDTMFCallAction alloc] initWithCallUUID:uuid digits:key type:CXPlayDTMFCallActionTypeHardPause];
    CXTransaction *transaction = [[CXTransaction alloc] init];
    [transaction addAction:dtmfAction];
    
    [self requestTransaction:transaction];
}

-(BOOL) isCallActive:(NSString *)uuidString
{
#ifdef DEBUG
    NSLog(@"[CallKeep][isCallActive] uuid = %@", uuidString);
#endif
    return [CallKeep isCallActive: uuidString];
}

- (void)requestTransaction:(CXTransaction *)transaction
{
    [self requestTransaction:transaction withSuccessListener:nil];
}

- (void)requestTransaction:(CXTransaction *)transaction
       withSuccessListener:(void(^)(CXAction*))onSuccess
{
#ifdef DEBUG
    NSLog(@"[CallKeep][requestTransaction] transaction = %@", transaction);
#endif
    if (self.callKeepCallController == nil) {
        self.callKeepCallController = [[CXCallController alloc] init];
    }
    [self.callKeepCallController requestTransaction:transaction completion:^(NSError * _Nullable error) {
        if (error != nil) {
            NSLog(@"[CallKeep][requestTransaction] Error requesting transaction (%@): (%@)", transaction.actions, error);
        } else {
            NSLog(@"[CallKeep][requestTransaction] Requested transaction successfully");
            if (onSuccess) {
                onSuccess([transaction.actions firstObject]);
            }
        }
    }];
}

+ (BOOL)isCallActive:(NSString *)uuidString
{
    CXCallObserver *callObserver = [[CXCallObserver alloc] init];
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:uuidString];
    
    for(CXCall *call in callObserver.calls){
        NSLog(@"[CallKeep] isCallActive %@ %d ?", call.UUID, [call.UUID isEqual:uuid]);
        if([call.UUID isEqual:[[NSUUID alloc] initWithUUIDString:uuidString]] && !call.hasConnected){
            return true;
        }
    }
    return false;
}

+ (void)endCallWithUUID:(NSString *)uuidString
                 reason:(int)reason
{
#ifdef DEBUG
    NSLog(@"[CallKeep][reportEndCallWithUUID] uuidString = %@ reason = %d", uuidString, reason);
#endif
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:uuidString];
    CXCallEndedReason reasonO;
    CXCallEndedReason* reasonE = nil;
    switch (reason) {
        case 1:
            reasonO = CXCallEndedReasonFailed;
            reasonE = &reasonO;
            break;
        case 2:
        case 6:
            reasonO = CXCallEndedReasonRemoteEnded;
            reasonE = &reasonO;
            break;
        case 3:
            reasonO = CXCallEndedReasonUnanswered;
            reasonE = &reasonO;
            break;
        case 4:
            reasonO = CXCallEndedReasonAnsweredElsewhere;
            reasonE = &reasonO;
            break;
        case 5:
            reasonO = CXCallEndedReasonDeclinedElsewhere;
            reasonE = &reasonO;
            break;
        default:
            break;
    }
    if (reasonE) {
        [sharedProvider reportCallWithUUID:uuid endedAtDate:[NSDate date] reason:*reasonE];
    }
}

+ (void)reportNewIncomingCall:(NSString *)uuidString
                       handle:(NSString *)handle
                   handleType:(NSString *)handleType
                     hasVideo:(BOOL)hasVideo
                   callerName:(NSString * _Nullable)callerName
                  fromPushKit:(BOOL)fromPushKit
                      payload:(NSDictionary * _Nullable)payload
{
    [CallKeep reportNewIncomingCall:uuidString handle:handle handleType:handleType hasVideo:hasVideo callerName:callerName fromPushKit:fromPushKit payload:payload withCompletionHandler:nil];
}


+ (void)reportNewIncomingCall:(NSString *)uuidString
                       handle:(NSString *)handle
                   handleType:(NSString *)handleType
                     hasVideo:(BOOL)hasVideo
                   callerName:(NSString * _Nullable)callerName
                  fromPushKit:(BOOL)fromPushKit
{
    [CallKeep reportNewIncomingCall: uuidString handle:handle handleType:handleType hasVideo:hasVideo callerName:callerName fromPushKit: fromPushKit payload:nil withCompletionHandler:nil];
}

+ (void)reportNewIncomingCall:(NSString *)uuidString
                       handle:(NSString *)handle
                   handleType:(NSString *)handleType
                     hasVideo:(BOOL)hasVideo
                   callerName:(NSString * _Nullable)callerName
                  fromPushKit:(BOOL)fromPushKit
                      payload:(NSDictionary * _Nullable)payload
        withCompletionHandler:(void (^_Nullable)(void))completion
{
#ifdef DEBUG
    NSLog(@"[CallKeep][reportNewIncomingCall] uuidString = %@", uuidString);
#endif
    [CallKeep initCallKitProvider];

    int _handleType = [CallKeep getHandleType:handleType];
    // COM-283: 不正な UUID 文字列だと NSUUID が nil になり
    // reportNewIncomingCallWithUUID: がクラッシュするため、必ず有効値に落とす。
    NSUUID *uuid = uuidString != nil ? [[NSUUID alloc] initWithUUIDString:uuidString] : nil;
    if (uuid == nil) {
        uuid = [NSUUID UUID];
        uuidString = [uuid UUIDString].lowercaseString;
    }
    // COM-283: CXHandle の value と イベント辞書は nil 不可（クラッシュする）。
    NSString *safeHandle = handle ?: @"anonymous";
    NSString *reportedUuid = uuidString;

    CXCallUpdate *callUpdate = [CallKeep createCallUpdate];
    callUpdate.remoteHandle = [[CXHandle alloc] initWithType:_handleType value:safeHandle];
    callUpdate.hasVideo = hasVideo;
    callUpdate.localizedCallerName = callerName;

    [sharedProvider reportNewIncomingCallWithUUID:uuid update:callUpdate completion:^(NSError * _Nullable error) {
        CallKeep *callKeep = [CallKeep allocWithZone: nil];
        [callKeep sendEventWithNameWrapper:CallKeepDidDisplayIncomingCall body:@{
            @"error": error && error.localizedDescription ? error.localizedDescription : @"",
            @"callUUID": reportedUuid,
            @"handle": safeHandle,
            @"name": callerName ? callerName : @"",
            @"hasVideo": @(hasVideo),
            @"fromPushKit": @(fromPushKit),
            @"additionalData": payload ? payload : @"",
        }];
        if (error == nil) {
            // Workaround per https://forums.developer.apple.com/message/169511
            if ([callKeep lessThanIos10_2]) {
                [callKeep configureAudioSession];
            }
        }
        if (completion != nil) {
            completion();
        }
    }];
}

+(CXCallUpdate*)createCallUpdate
{
    CXCallUpdate *callUpdate = [[CXCallUpdate alloc] init];
    callUpdate.supportsDTMF = settings[@"supportsDTMF"] ? [settings[@"supportsDTMF"] boolValue] : NO;
    callUpdate.supportsHolding = settings[@"supportsHolding"] ? [settings[@"supportsHolding"] boolValue] : NO;
    callUpdate.supportsGrouping = settings[@"supportsGrouping"] ? [settings[@"supportsGrouping"] boolValue] : NO;
    callUpdate.supportsUngrouping = settings[@"supportsUngrouping"] ? [settings[@"supportsUngrouping"] boolValue] : NO;
    
    return callUpdate;
}

// Update call contact info
// @deprecated
-(void) reportUpdatedCall:(NSString *)uuidString contactIdentifier:(NSString *)contactIdentifier
{
#ifdef DEBUG
    NSLog(@"[CallKeep][reportUpdatedCall] contactIdentifier = %@", contactIdentifier);
#endif
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:uuidString];
    CXCallUpdate *callUpdate = [[CXCallUpdate alloc] init];
    callUpdate.localizedCallerName = contactIdentifier;
    
    [self.callKeepProvider reportCallWithUUID:uuid updated:callUpdate];
}

- (BOOL)lessThanIos10_2
{
    if (_version.majorVersion < 10) {
        return YES;
    } else if (_version.majorVersion > 10) {
        return NO;
    } else {
        return _version.minorVersion < 2;
    }
}

+ (int)getHandleType:(NSString *)handleType
{
    int _handleType;
    if ([handleType isEqualToString:@"generic"]) {
        _handleType = CXHandleTypeGeneric;
    } else if ([handleType isEqualToString:@"number"]) {
        _handleType = CXHandleTypePhoneNumber;
    } else if ([handleType isEqualToString:@"email"]) {
        _handleType = CXHandleTypeEmailAddress;
    } else {
        _handleType = CXHandleTypeGeneric;
    }
    return _handleType;
}

// Whether the calls this provider ends from now on are kept in the system's Recents.
// iOS reads the setting when each call ends, so an app can keep a call it replaces out of Recents.
- (void)setIncludesCallsInRecents:(BOOL)include
{
    CXProvider *provider = self.callKeepProvider;
    if (provider == nil || ![provider respondsToSelector:@selector(setConfiguration:)]) {
        return;
    }
    CXProviderConfiguration *configuration = [provider.configuration copy];
    configuration.includesCallsInRecents = include;
    provider.configuration = configuration;
}

+ (CXProviderConfiguration *)getProviderConfiguration:(NSDictionary*)settings
{
#ifdef DEBUG
    NSLog(@"[CallKeep][getProviderConfiguration]");
#endif
    NSString *appName = @"Unknown App";
    if (settings != nil) {
        appName = settings[@"appName"];
    }
    CXProviderConfiguration *providerConfiguration = [[CXProviderConfiguration alloc] initWithLocalizedName:appName];
    providerConfiguration.supportsVideo = YES;
    providerConfiguration.maximumCallGroups = 3;
    providerConfiguration.maximumCallsPerCallGroup = 1;
    if(settings[@"handleType"]){
        int _handleType = [CallKeep getHandleType:settings[@"handleType"]];
        providerConfiguration.supportedHandleTypes = [NSSet setWithObjects:[NSNumber numberWithInteger:_handleType], nil];
    }else{
        providerConfiguration.supportedHandleTypes = [NSSet setWithObjects:[NSNumber numberWithInteger:CXHandleTypePhoneNumber], nil];
    }
    if (settings[@"supportsVideo"]) {
        providerConfiguration.supportsVideo = [settings[@"supportsVideo"] boolValue];
    }
    if (settings[@"maximumCallGroups"]) {
        providerConfiguration.maximumCallGroups = [settings[@"maximumCallGroups"] integerValue];
    }
    if (settings[@"maximumCallsPerCallGroup"]) {
        providerConfiguration.maximumCallsPerCallGroup = [settings[@"maximumCallsPerCallGroup"] integerValue];
    }
    if (settings[@"imageName"]) {
        providerConfiguration.iconTemplateImageData = UIImagePNGRepresentation([UIImage imageNamed:settings[@"imageName"]]);
    }
    if (settings[@"ringtoneSound"]) {
        providerConfiguration.ringtoneSound = settings[@"ringtoneSound"];
    }
    if (@available(iOS 11.0, *)) {
        if (settings[@"includesCallsInRecents"]) {
            providerConfiguration.includesCallsInRecents = [settings[@"includesCallsInRecents"] boolValue];
        }
    }
    return providerConfiguration;
}

- (void)configureAudioSession
{
#ifdef DEBUG
    NSLog(@"[CallKeep][configureAudioSession] Activating audio session");
#endif
    
    AVAudioSession* audioSession = [AVAudioSession sharedInstance];
    [audioSession setCategory:AVAudioSessionCategoryPlayAndRecord withOptions:AVAudioSessionCategoryOptionAllowBluetooth error:nil];
    
    [audioSession setMode:AVAudioSessionModeVoiceChat error:nil];
    
    double sampleRate = 44100.0;
    [audioSession setPreferredSampleRate:sampleRate error:nil];
    
    NSTimeInterval bufferDuration = .005;
    [audioSession setPreferredIOBufferDuration:bufferDuration error:nil];
    [audioSession setActive:TRUE error:nil];
}

+ (BOOL)application:(UIApplication *)application
            openURL:(NSURL *)url
            options:(NSDictionary<UIApplicationOpenURLOptionsKey, id> *)options NS_AVAILABLE_IOS(9_0)
{
#ifdef DEBUG
    NSLog(@"[CallKeep][application:openURL]");
#endif
    /*
     NSString *handle = [url startCallHandle];
     if (handle != nil && handle.length > 0 ){
     NSDictionary *userInfo = @{
     @"handle": handle,
     @"video": @NO
     };
     [[NSNotificationCenter defaultCenter] postNotificationName:CallKeepHandleStartCallNotification
     object:self
     userInfo:userInfo];
     return YES;
     }
     return NO;
     */
    return YES;
}

+ (BOOL)application:(UIApplication *)application
continueUserActivity:(NSUserActivity *)userActivity
 restorationHandler:(void(^)(NSArray<id<UIUserActivityRestoring>> * _Nonnull restorableObjects))restorationHandler
{
#ifdef DEBUG
    NSLog(@"[CallKeep][application:continueUserActivity]");
#endif
    INInteraction *interaction = userActivity.interaction;
    INPerson *contact;
    NSString *handle;
    NSString *displayName;
    BOOL isAudioCall;
    BOOL isVideoCall;
    
    //HACK TO AVOID XCODE 10 COMPILE CRASH
    //REMOVE ON NEXT MAJOR RELEASE OF CALLKIT
#if __IPHONE_OS_VERSION_MAX_ALLOWED >= 130000
    //XCode 11
    // iOS 13 returns an INStartCallIntent userActivity type
    if (@available(iOS 13, *)) {
        INStartCallIntent *intent = (INStartCallIntent*)interaction.intent;
        // callCapability is not available on iOS > 13.2, but it is in 13.1 weirdly...
        if ([intent respondsToSelector:@selector(callCapability)]) {
            isAudioCall = intent.callCapability == INCallCapabilityAudioCall;
            isVideoCall = intent.callCapability == INCallCapabilityVideoCall;
        } else {
            isAudioCall = [userActivity.activityType isEqualToString:INStartAudioCallIntentIdentifier];
            isVideoCall = [userActivity.activityType isEqualToString:INStartVideoCallIntentIdentifier];
        }
    } else {
#endif
        //XCode 10 and below
        isAudioCall = [userActivity.activityType isEqualToString:INStartAudioCallIntentIdentifier];
        isVideoCall = [userActivity.activityType isEqualToString:INStartVideoCallIntentIdentifier];
        //HACK TO AVOID XCODE 10 COMPILE CRASH
        //REMOVE ON NEXT MAJOR RELEASE OF CALLKIT
#if __IPHONE_OS_VERSION_MAX_ALLOWED >= 130000
    }
#endif
    
    if (isAudioCall) {
        INStartAudioCallIntent *startAudioCallIntent = (INStartAudioCallIntent *)interaction.intent;
        contact = [startAudioCallIntent.contacts firstObject];
    } else if (isVideoCall) {
        INStartVideoCallIntent *startVideoCallIntent = (INStartVideoCallIntent *)interaction.intent;
        contact = [startVideoCallIntent.contacts firstObject];
    }
    
    if (contact != nil) {
        handle = contact.personHandle.value;
        displayName = contact.displayName;
    }
    
    if (handle != nil && handle.length > 0 ){
        NSDictionary *userInfo = @{
            @"handle": handle,
            @"name": displayName,
            @"video": @(isVideoCall)
        };
        
        CallKeep *callKeep = [CallKeep allocWithZone: nil];
        [callKeep sendEventWithNameWrapper:CallKeepDidReceiveStartCallAction body:userInfo];
        return YES;
    }
    return NO;
}

+ (BOOL)requiresMainQueueSetup
{
    return YES;
}

#pragma mark - CXProviderDelegate

- (void)providerDidReset:(CXProvider *)provider{
#ifdef DEBUG
    NSLog(@"[CallKeep][providerDidReset]");
#endif
    //this means something big changed, so tell the JS. The JS should
    //probably respond by hanging up all calls.
    [self sendEventWithNameWrapper:CallKeepProviderReset body:@{}];
}

// Starting outgoing call
- (void)provider:(CXProvider *)provider performStartCallAction:(CXStartCallAction *)action
{
#ifdef DEBUG
    NSLog(@"[CallKeep][CXProviderDelegate][provider:performStartCallAction]");
#endif
    //do this first, audio sessions are flakey
    [self configureAudioSession];
    //tell the JS to actually make the call
    [self sendEventWithNameWrapper:CallKeepDidReceiveStartCallAction body:@{ @"callUUID": [action.callUUID.UUIDString lowercaseString], @"handle": action.handle.value }];
    [action fulfill];
}

// Answering incoming call
- (void)provider:(CXProvider *)provider performAnswerCallAction:(CXAnswerCallAction *)action
{
#ifdef DEBUG
    NSLog(@"[CallKeep][CXProviderDelegate][provider:performAnswerCallAction]");
#endif
    [self configureAudioSession];
    [self sendEventWithNameWrapper:CallKeepPerformAnswerCallAction body:@{ @"callUUID": [action.callUUID.UUIDString lowercaseString] }];
    [action fulfill];
}

// Ending incoming call
- (void)provider:(CXProvider *)provider performEndCallAction:(CXEndCallAction *)action
{
#ifdef DEBUG
    NSLog(@"[CallKeep][CXProviderDelegate][provider:performEndCallAction]");
#endif
    [self sendEventWithNameWrapper:CallKeepPerformEndCallAction body:@{ @"callUUID": [action.callUUID.UUIDString lowercaseString] }];
    [action fulfill];
}

-(void)provider:(CXProvider *)provider performSetHeldCallAction:(CXSetHeldCallAction *)action
{
#ifdef DEBUG
    NSLog(@"[CallKeep][CXProviderDelegate][provider:performSetHeldCallAction]");
#endif
    
    [self sendEventWithNameWrapper:CallKeepDidToggleHoldAction body:@{ @"hold": @(action.onHold), @"callUUID": [action.callUUID.UUIDString lowercaseString] }];
    [action fulfill];
}

- (void)provider:(CXProvider *)provider performPlayDTMFCallAction:(CXPlayDTMFCallAction *)action {
#ifdef DEBUG
    NSLog(@"[CallKeep][CXProviderDelegate][provider:performPlayDTMFCallAction]");
#endif
    [self sendEventWithNameWrapper:CallKeepPerformPlayDTMFCallAction body:@{ @"digits": action.digits, @"callUUID": [action.callUUID.UUIDString lowercaseString] }];
    [action fulfill];
}

-(void)provider:(CXProvider *)provider performSetMutedCallAction:(CXSetMutedCallAction *)action
{
#ifdef DEBUG
    NSLog(@"[CallKeep][CXProviderDelegate][provider:performSetMutedCallAction]");
#endif
    
    [self sendEventWithNameWrapper:CallKeepDidPerformSetMutedCallAction body:@{ @"muted": @(action.muted), @"callUUID": [action.callUUID.UUIDString lowercaseString] }];
    [action fulfill];
}

- (void)provider:(CXProvider *)provider timedOutPerformingAction:(CXAction *)action
{
#ifdef DEBUG
    NSLog(@"[CallKeep][CXProviderDelegate][provider:timedOutPerformingAction]");
#endif
    NSDictionary* body;
    if ([action isKindOfClass:[CXAnswerCallAction class]]) {
        CXAnswerCallAction* answerAction = ((CXAnswerCallAction*)action);
        body = @{ @"callUUID": [answerAction.callUUID.UUIDString lowercaseString], @"action": CallKeepActionAnswer };
    } else if ([action isKindOfClass:[CXEndCallAction class]]) {
        CXEndCallAction* answerAction = ((CXEndCallAction*)action);
        body = @{ @"callUUID": [answerAction.callUUID.UUIDString lowercaseString], @"action": CallKeepActionEnd };
    }
    
    if (body) {
        [self sendEventWithNameWrapper:CallKeepDidFailCallAction body:body];
    }
}

- (void)provider:(CXProvider *)provider didActivateAudioSession:(AVAudioSession *)audioSession
{
#ifdef DEBUG
    NSLog(@"[CallKeep][CXProviderDelegate][provider:didActivateAudioSession]");
#endif
    [self sendDefaultAudioInterruptionNotificationToStartAudioResource];
    [self configureAudioSession];
    [self sendEventWithNameWrapper:CallKeepDidActivateAudioSession body:@{}];
}

- (void)provider:(CXProvider *)provider didDeactivateAudioSession:(AVAudioSession *)audioSession
{
#ifdef DEBUG
    NSLog(@"[CallKeep][CXProviderDelegate][provider:didDeactivateAudioSession]");
#endif
    [self sendEventWithNameWrapper:CallKeepDidDeactivateAudioSession body:@{}];
}

-(void)sendDefaultAudioInterruptionNotificationToStartAudioResource
{
    NSDictionary *userInfo = @{
        AVAudioSessionInterruptionTypeKey: [NSNumber numberWithInt:AVAudioSessionInterruptionTypeEnded],
        AVAudioSessionInterruptionOptionKey: [NSNumber numberWithInt:AVAudioSessionInterruptionOptionShouldResume]
    };
    [[NSNotificationCenter defaultCenter] postNotificationName:AVAudioSessionInterruptionNotification object:nil userInfo:userInfo];
}

@end
