// Phone apps' requests to the model (VioletAgent/AppModel.swift), with a fake
// model: the queue, images arriving in pieces, the schema check and its one
// retry, cancels and a phone that goes away.
import AppKit
import Foundation

final class FakeModel: AppAnswerer {
    var label: String { "fake" }
    var asked: [AppQuestion] = []
    var replies: [String] = []
    var pending: [(Result<String, AppModelError>) -> Void] = []
    var cancels = 0
    func answer(_ q: AppQuestion, done: @escaping (Result<String, AppModelError>) -> Void) -> () -> Void {
        asked.append(q)
        if !replies.isEmpty { done(.success(replies.removeFirst())) } else { pending.append(done) }
        return { self.cancels += 1 }
    }
    func stop() {}
}

func spin() { RunLoop.main.run(until: Date().addingTimeInterval(0.05)) }

func part(_ id: UInt32, _ index: UInt8, _ offset: UInt32, _ bytes: Data) -> Data {
    var d = Data()
    withUnsafeBytes(of: id.littleEndian) { d.append(contentsOf: $0) }
    d.append(index)
    withUnsafeBytes(of: offset.littleEndian) { d.append(contentsOf: $0) }
    return d + bytes
}

@main
enum AppModelHost {
    static func main() throws {
        if CommandLine.arguments.dropFirst().first == "app-server" { return AppModelCodexHost.serve() }
        try AppModelCodexHost.run()
        // JSON in a reply, and the schema check.
        let macros: [String: Any] = ["type": "object", "required": ["kcal", "protein_g"], "additionalProperties": false,
                                     "properties": ["kcal": ["type": "number", "minimum": 0], "protein_g": ["type": "number"]]]
        precondition(AppModelText.json(in: "```json\n{\"kcal\": 210, \"protein_g\": 12}\n```") != nil)
        precondition(AppModelText.json(in: "Sure: {\"a\": \"}\"} done") as? [String: String] == ["a": "}"])
        precondition(AppModelText.json(in: "no json here") == nil)
        precondition(AppModelText.mismatch(["kcal": 210, "protein_g": 12.5], macros) == nil)
        precondition(AppModelText.mismatch(["kcal": 210], macros) == "$.protein_g is missing")
        precondition(AppModelText.mismatch(["kcal": -1, "protein_g": 1], macros) != nil)
        precondition(AppModelText.mismatch(["kcal": true, "protein_g": 1], macros) == "$.kcal should be number")
        precondition(AppModelText.mismatch(["kcal": 1, "protein_g": 1, "x": 1], macros) == "$.x is not allowed")
        precondition(AppModelText.mismatch([1, 2.5], ["type": "array", "items": ["type": "integer"]]) == "$[1] should be integer")
        precondition(AppModelText.strict(macros))
        precondition(!AppModelText.strict(["type": "object", "properties": ["a": ["type": "string"]]]))
        // The local model's request carries the schema rule and images as data URLs.
        let q = AppQuestion(app: "meals", system: "", prompt: "2 eggs", images: [("image/jpeg", Data([1, 2]))], schema: macros, maxTokens: nil)
        let body = ChatCompletionsAnswerer.body(q)
        let messages = body["messages"] as! [[String: Any]]
        precondition((messages[0]["content"] as! String).contains("JSON Schema"))
        precondition(((messages[1]["content"] as! [[String: Any]])[1]["image_url"] as! [String: String])["url"] == "data:image/jpeg;base64,AQI=")

        // The service.
        let service = AppModelService()
        let model = FakeModel()
        var sent: [[String: Any]] = []
        var recipients: [String] = []
        service.send = { phone, message in recipients.append(phone); sent.append(message) }
        service.make = { _ in model }
        service.receive(["t": "llm", "id": 1, "app": "meals", "prompt": "hi"], phone: "p")
        precondition(sent.last?["code"] as? String == "unavailable", "no backend yet")
        service.setBackend(.chat(port: 1))

        // A schema answer that is wrong once is asked again, then delivered as JSON.
        model.replies = ["about 200 calories", "{\"kcal\": 210, \"protein_g\": 12}"]
        service.receive(["t": "llm", "id": 2, "app": "meals", "prompt": "2 eggs", "schema": macros], phone: "p")
        spin()
        precondition(model.asked.count == 2 && model.asked[1].prompt.contains("rejected"), "\(model.asked.map(\.prompt))")
        let done = sent.last!
        precondition(done["t"] as? String == "llm_result" && done["ok"] as? Bool == true && (done["json"] as? [String: Any])?["kcal"] as? Int == 210, "\(done)")

        // Twice wrong: invalid.
        model.replies = ["nope", "still nope"]
        service.receive(["t": "llm", "id": 3, "app": "meals", "prompt": "x", "schema": macros], phone: "p")
        spin()
        precondition(sent.last?["code"] as? String == "invalid", "\(sent.last!)")

        // An image arrives in pieces; the question waits for all of it.
        let rgb = Data(repeating: 128, count: 4 * 2 * 3)
        model.asked.removeAll()
        model.replies = ["a grey square"]
        service.receive(["t": "llm", "id": 4, "app": "snap", "prompt": "what is this?",
                         "images": [["type": "rgb", "width": 4, "height": 2, "bytes": rgb.count]]], phone: "p")
        precondition(model.asked.isEmpty, "asked before the image arrived")
        service.part(part(4, 0, 0, rgb.prefix(10)), phone: "p")
        precondition(model.asked.isEmpty)
        service.part(part(4, 0, 10, rgb.dropFirst(10)), phone: "p")
        spin()
        precondition(model.asked.count == 1 && model.asked[0].images.first?.mime == "image/jpeg")
        precondition(NSBitmapImageRep(data: model.asked[0].images[0].data)?.pixelsWide == 4)
        precondition(sent.last?["text"] as? String == "a grey square")

        // One at a time: the second waits; a cancel of the running one moves on.
        model.asked.removeAll()
        service.receive(["t": "llm", "id": 5, "app": "a", "prompt": "one"], phone: "p")
        service.receive(["t": "llm", "id": 6, "app": "b", "prompt": "two"], phone: "p")
        precondition(model.asked.count == 1)
        service.cancel(id: 5, phone: "p")
        precondition(model.cancels == 1 && model.asked.count == 2 && model.asked[1].prompt == "two")
        model.pending.removeFirst()(.success("late answer to the cancelled one"))
        model.pending.removeFirst()(.success("two done"))
        spin()
        precondition(sent.last?["id"] as? Int == 6 && sent.last?["text"] as? String == "two done", "\(sent.last!)")

        // The same app-local ID can be streaming on both phones. A ready request
        // passes an incomplete upload. A repeated chunk cannot fill a missing range.
        let imageRequest: [String: Any] = ["id": 1, "images": [["type": "rgb", "width": 4, "height": 2, "bytes": rgb.count]]]
        service.receive(imageRequest, phone: "a")
        service.receive(imageRequest, phone: "b")
        let count = model.asked.count
        service.part(part(1, 0, 10, rgb.dropFirst(10)), phone: "b")
        service.part(part(1, 0, 10, rgb.dropFirst(10)), phone: "b")
        service.part(part(1, 0, 0, rgb.prefix(10)), phone: "a")
        precondition(model.asked.count == count)
        service.part(part(1, 0, 0, rgb.prefix(10)), phone: "b")
        precondition(model.asked.count == count + 1 && recipients.last == "b")
        service.part(part(1, 0, 10, rgb.dropFirst(10)), phone: "a")
        service.drop(phone: "b")
        precondition(model.asked.count == count + 2 && recipients.last == "a")
        let afterDrop = sent.count
        model.pending.removeFirst()(.success("stale reply for b"))
        precondition(sent.count == afterDrop)
        model.pending.removeFirst()(.success("only for a"))
        precondition(recipients.last == "a" && sent.last?["text"] as? String == "only for a")

        // A phone that goes away takes its requests with it; a full queue is busy.
        for id in 10..<(10 + AppModelService.maxPerPhone) { service.receive(["t": "llm", "id": id, "app": "a", "prompt": "q"], phone: "p") }
        service.receive(["t": "llm", "id": 99, "app": "a", "prompt": "q"], phone: "p")
        precondition(sent.last?["code"] as? String == "busy")
        for phone in ["r", "s"] {
            for id in 0..<AppModelService.maxPerPhone { service.receive(["id": id, "prompt": phone], phone: phone) }
        }
        service.receive(["id": 77], phone: "other")
        precondition(recipients.last == "other" && sent.last?["code"] as? String == "busy")
        service.drop(phone: "r")
        service.drop(phone: "s")
        service.drop(phone: "p")
        let before = model.asked.count
        service.receive(["t": "llm", "id": 100, "app": "a", "prompt": "after"], phone: "q")
        precondition(model.asked.count == before + 1 && model.asked.last?.prompt == "after")

        // Retiring the cached model on account change stops it and fails any in-flight request cleanly,
        // even when the backend enum value (e.g. CLI binary path) has not changed.
        let retireService = AppModelService()
        var retiredModels: [FakeModel] = []
        var retireSent: [[String: Any]] = []
        retireService.send = { _, message in retireSent.append(message) }
        retireService.make = { _ in
            let m = FakeModel()
            retiredModels.append(m)
            return m
        }
        retireService.setBackend(.claude(binary: "/usr/local/bin/claude"))
        retireService.receive(["t": "llm", "id": 201, "app": "notes", "prompt": "before switch"], phone: "p1")
        precondition(retiredModels.count == 1 && retiredModels[0].asked.count == 1)
        retireService.retireModel(where: { if case .claude = $0 { return true }; return false })
        precondition(retiredModels[0].cancels == 1 && retireSent.last?["code"] as? String == "unavailable")
        // Stale completion from the retired model must be ignored.
        let countAfterRetire = retireSent.count
        retiredModels[0].pending.removeFirst()(.success("late result from previous account"))
        precondition(retireSent.count == countAfterRetire)
        // Next request instantiates a fresh model for the new account generation.
        retireService.receive(["t": "llm", "id": 202, "app": "notes", "prompt": "after switch"], phone: "p1")
        precondition(retiredModels.count == 2 && retiredModels[1].asked.count == 1)

        // Off: refused.
        service.enabled = false
        service.receive(["t": "llm", "id": 101, "app": "a", "prompt": "q"], phone: "q")
        precondition(sent.last?["code"] as? String == "unavailable")
        print("app model host: ok")
    }
}
